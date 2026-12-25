import {
  evaluateRevocationMatrixCompleteness,
  type CapabilityAssertion,
  type CapabilityTriState,
  type ProbeTargetKind,
  type ProviderRevocationChannelKey,
  type RevocationCapabilitySection,
  type RevocationChannelCapability,
  type RevocationMatrixCell,
} from '@torchlink/core-sdk/provider-capability';
import { PolicyViolationError } from '../guardrails';
import { MinimalImapClient } from '../protocols/imap-client';
import type { AccountEndpointConfig, CalDavConfig, RevokeMode } from '../types';

export interface RevocationChannelObservation {
  channel: ProviderRevocationChannelKey;
  authKind: RevocationChannelCapability['authKind'];
  direction: RevocationChannelCapability['direction'];
  applicable: boolean;
  apiRevokeSupported: RevocationChannelCapability['apiRevokeSupported'];
  t0Ms: number | null;
  t1Ms: number | null;
  t2Ms: number | null;
  operatorPromptConfirmedAtMs?: number | null;
  serverInitiatedDisconnect: boolean;
  clientSideDisconnectOnly: boolean;
  reconnectedAfterDisconnect?: boolean;
  providerAuditRecordPresent: boolean;
  newPlatformActionsAfterT0: number | null;
  evidenceId?: string;
  evidenceNote: string;
  evidenceRefs?: string[];
}

export interface RevocationRoundReport {
  round: number;
  roundId?: string;
  stateKind: 'idle' | 'active' | 'queued';
  observations: RevocationChannelObservation[];
}

export interface EvaluateRevocationAuditOptions {
  revokeMode: RevokeMode;
  targetKind: ProbeTargetKind;
  rounds: RevocationRoundReport[];
  canIsolateBotFromHumanMailbox: CapabilityTriState;
  canRevokeReadAccess: CapabilityTriState;
  crossTenantLeakDetected?: boolean;
  freshLoginRejectedImmediately?: boolean | 'unknown';
  stopOperationExecuted?: boolean;
}

export interface EvaluateRevocationAuditResult {
  section: RevocationCapabilitySection;
  assertions: CapabilityAssertion[];
  stopBannerText: string;
  neverClaimsAllStopped: boolean;
}

function toIsoOrNull(ms: number | null | undefined): string | null {
  return ms !== null && ms !== undefined && Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function strictDeltaSec(
  startMs: number | null,
  endMs: number | null,
): { sec: number | null; reversed: boolean } {
  if (startMs === null || endMs === null) return { sec: null, reversed: false };
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) return { sec: null, reversed: false };
  if (endMs < startMs) {
    return { sec: null, reversed: true };
  }
  return { sec: Number(((endMs - startMs) / 1000).toFixed(3)), reversed: false };
}

function defaultChannel(
  channel: ProviderRevocationChannelKey,
  authKind: RevocationChannelCapability['authKind'],
  direction: RevocationChannelCapability['direction'],
  applicable = true,
): RevocationChannelCapability {
  return {
    channel,
    authKind,
    direction,
    applicable,
    apiRevokeSupported: 'unknown',
    autoVerifiability: 'unknown_inherent',
    status: applicable ? 'unverified' : 'pass',
    clientSideDisconnectOnly: false,
    timestampReversed: false,
    operatorPromptConfirmedAt: null,
    t0: null,
    t1: null,
    t2: null,
    t2MinusT0Sec: null,
    t2MinusT1Sec: null,
    maxResidualWindowSec: null,
    evidenceNote: applicable ? '尚未完成该通道撤权实测，强制保持未证实（unknown）。' : '不适用。',
    evidenceRefs: [],
  };
}

/**
 * Evaluates multi-round revocation observations across all 6 channels & derived (authMode x direction x idle/active) matrix:
 * - Deduplicates repeated observations per cell by independent roundId/round, evidenceId, AND (t0,t1,t2) window (R2-B3)
 * - Counts duplicate observations in `duplicateRoundObservationsIgnored` and NEVER double-counts them
 * - Rejects reversed timestamps (T2 < T1 or T2 < T0) as invalid/unverified
 * - Validates complete required coverage matrix derived from applicable auth channels
 */
export function evaluateRevocationAudit(
  options: EvaluateRevocationAuditOptions,
): EvaluateRevocationAuditResult {
  const {
    revokeMode,
    rounds,
    canIsolateBotFromHumanMailbox,
    canRevokeReadAccess,
    crossTenantLeakDetected = false,
    freshLoginRejectedImmediately = 'unknown',
    stopOperationExecuted = rounds.length > 0,
  } = options;

  const channels: RevocationCapabilitySection['channels'] = {
    app_password: defaultChannel('app_password', 'app_password', 'bidirectional', true),
    oauth_token: defaultChannel('oauth_token', 'oauth', 'bidirectional', false),
    active_sessions: defaultChannel('active_sessions', 'session', 'bidirectional', true),
    forwarding_and_filter_rules: defaultChannel(
      'forwarding_and_filter_rules',
      'rules',
      'inbound',
      true,
    ),
    caldav_token: defaultChannel('caldav_token', 'caldav', 'bidirectional', false),
    post_mailbox_human_usability: defaultChannel(
      'post_mailbox_human_usability',
      'human_mailbox',
      'management',
      true,
    ),
  };

  const obsByChannel = new Map<
    ProviderRevocationChannelKey,
    Array<{ round: RevocationRoundReport; obs: RevocationChannelObservation }>
  >();

  let sawAnyMeasuredPlatformActions = false;
  let sawAnyUnmeasuredPlatformActions = false;
  let totalNewPlatformActionsAfterT0 = 0;
  let duplicateRoundObservationsIgnored = 0;

  // Matrix tracking per (authMode x direction x connectionState) with strict independent-round deduplication
  type MatrixKey = `${'oauth' | 'app_password'}:${'inbound' | 'outbound'}:${'idle' | 'active'}`;
  const matrixAccumulator = new Map<
    MatrixKey,
    {
      authMode: 'oauth' | 'app_password';
      direction: 'inbound' | 'outbound';
      connectionState: 'idle' | 'active';
      passedRounds: number;
      failedRounds: number;
      unverifiedRounds: number;
      maxT2MinusT0Sec: number | null;
      seenRoundKeys: Set<string>;
      seenEvidenceIds: Set<string>;
      seenTimeWindows: Set<string>;
    }
  >();

  const distinctRoundSignatures = new Set<string>();

  for (const round of rounds) {
    const firstTs = round.observations.find((o) => o.t0Ms !== null);
    const roundSig = `${round.roundId ?? `r${round.round}`}:${round.stateKind}:${firstTs?.t0Ms ?? 'none'}:${firstTs?.t2Ms ?? 'none'}`;
    distinctRoundSignatures.add(roundSig);

    for (const obs of round.observations) {
      if (obs.applicable) {
        if (obs.newPlatformActionsAfterT0 === null) {
          sawAnyUnmeasuredPlatformActions = true;
        } else {
          sawAnyMeasuredPlatformActions = true;
          totalNewPlatformActionsAfterT0 += obs.newPlatformActionsAfterT0;
        }
      }
      const list = obsByChannel.get(obs.channel) ?? [];
      list.push({ round, obs });
      obsByChannel.set(obs.channel, list);
    }
  }

  let globalT0Ms: number | null = null;
  let globalT1Ms: number | null = null;
  let globalT2Ms: number | null = null;
  let maxT2MinusT0Sec: number | null = null;
  let maxT2MinusT1Sec: number | null = null;
  let activeIdleDisconnectedOnRevoke: boolean | 'unknown' = 'unknown';
  let activeIdleDisconnectLatencyMs: number | null = null;

  const assertions: CapabilityAssertion[] = [];
  const evidenceRefs: string[] = [];

  for (const [channelKey, entries] of obsByChannel.entries()) {
    const latest = entries[entries.length - 1]!.obs;
    const applicable = entries.some((e) => e.obs.applicable);
    if (!applicable) {
      channels[channelKey] = defaultChannel(
        channelKey,
        latest.authKind,
        latest.direction,
        false,
      );
      continue;
    }

    let worstStatus: CapabilityTriState = 'pass';
    let anyClientOnly = false;
    let anyTimestampReversed = false;
    let worstT2MinusT0: number | null = null;
    let worstT2MinusT1: number | null = null;
    let repT0: number | null = null;
    let repT1: number | null = null;
    let repT2: number | null = null;
    let repOperatorConfirmed: number | null = null;
    const notes: string[] = [];
    const refs: string[] = [];

    for (const { round, obs } of entries) {
      if (obs.evidenceRefs) refs.push(...obs.evidenceRefs);
      if (obs.operatorPromptConfirmedAtMs) {
        repOperatorConfirmed = obs.operatorPromptConfirmedAtMs;
      }

      const d0 = strictDeltaSec(obs.t0Ms, obs.t2Ms);
      const d1 = strictDeltaSec(obs.t1Ms, obs.t2Ms);
      const reversed = d0.reversed || d1.reversed;
      if (reversed) {
        anyTimestampReversed = true;
      }

      if (!reversed) {
        if (obs.t0Ms !== null) {
          repT0 = repT0 === null ? obs.t0Ms : Math.min(repT0, obs.t0Ms);
          globalT0Ms = globalT0Ms === null ? obs.t0Ms : Math.min(globalT0Ms, obs.t0Ms);
        }
        if (obs.t1Ms !== null) {
          repT1 = repT1 === null ? obs.t1Ms : Math.max(repT1, obs.t1Ms);
          globalT1Ms = globalT1Ms === null ? obs.t1Ms : Math.max(globalT1Ms, obs.t1Ms);
        }
        if (obs.t2Ms !== null) {
          repT2 = repT2 === null ? obs.t2Ms : Math.max(repT2, obs.t2Ms);
          globalT2Ms = globalT2Ms === null ? obs.t2Ms : Math.max(globalT2Ms, obs.t2Ms);
        }
        if (d0.sec !== null) {
          worstT2MinusT0 = worstT2MinusT0 === null ? d0.sec : Math.max(worstT2MinusT0, d0.sec);
          maxT2MinusT0Sec = maxT2MinusT0Sec === null ? d0.sec : Math.max(maxT2MinusT0Sec, d0.sec);
        }
        if (d1.sec !== null) {
          worstT2MinusT1 = worstT2MinusT1 === null ? d1.sec : Math.max(worstT2MinusT1, d1.sec);
          maxT2MinusT1Sec = maxT2MinusT1Sec === null ? d1.sec : Math.max(maxT2MinusT1Sec, d1.sec);
        }
      }

      if (obs.clientSideDisconnectOnly) {
        anyClientOnly = true;
      }

      let obsStatus: CapabilityTriState = 'pass';
      if (obs.newPlatformActionsAfterT0 !== null && obs.newPlatformActionsAfterT0 > 0) {
        obsStatus = 'fail';
        notes.push(`T0 后存在 ${obs.newPlatformActionsAfterT0} 次新增平台自动动作`);
      } else if (obs.reconnectedAfterDisconnect) {
        obsStatus = 'fail';
        notes.push('旧连接先断后恢复（撤权未持续生效）');
      } else if (reversed) {
        obsStatus = 'unverified';
        notes.push('检测到逆序时间戳（T2 早于 T1 或 T0，连接可能撤权前已提前断开），本轮观测无效记 unverified');
      } else if (
        obs.clientSideDisconnectOnly ||
        obs.t0Ms === null ||
        obs.t1Ms === null ||
        obs.t2Ms === null ||
        !obs.serverInitiatedDisconnect ||
        !obs.providerAuditRecordPresent ||
        obs.newPlatformActionsAfterT0 === null
      ) {
        obsStatus = 'unverified';
        if (obs.clientSideDisconnectOnly) notes.push('仅客户端主动断开，缺乏服务端终止实证');
        if (!obs.providerAuditRecordPresent) notes.push('服务商管理端无撤权/审计记录');
        if (obs.t0Ms === null || obs.t1Ms === null || obs.t2Ms === null) {
          notes.push('缺少完整 T0/T1/T2 时间戳');
        }
        if (!obs.serverInitiatedDisconnect) notes.push('旧连接未被服务端主动终止');
        if (obs.newPlatformActionsAfterT0 === null) notes.push('未独立验证 T0 后新增平台动作计数');
      } else {
        notes.push(obs.evidenceNote);
      }

      if (obsStatus === 'fail') {
        worstStatus = 'fail';
      } else if (obsStatus === 'unverified' && worstStatus !== 'fail') {
        worstStatus = 'unverified';
      }

      // Accumulate matrix coverage with STRICT independent round / evidence / time-window deduplication (R2-B3)
      if (
        (obs.authKind === 'oauth' || obs.authKind === 'app_password') &&
        (round.stateKind === 'idle' || round.stateKind === 'active')
      ) {
        const directions: Array<'inbound' | 'outbound'> =
          obs.direction === 'bidirectional'
            ? ['inbound', 'outbound']
            : obs.direction === 'inbound' || obs.direction === 'outbound'
              ? [obs.direction]
              : [];

        const roundKey = round.roundId ? `id:${round.roundId}` : `num:${round.round}`;
        const evidenceKey =
          obs.evidenceId?.trim() ||
          (obs.evidenceRefs && obs.evidenceRefs.length > 0
            ? [...obs.evidenceRefs].sort().join('|')
            : '');
        const timeWindowKey =
          obs.t0Ms !== null && obs.t1Ms !== null && obs.t2Ms !== null
            ? `${obs.t0Ms}:${obs.t1Ms}:${obs.t2Ms}`
            : '';

        for (const dir of directions) {
          const mKey: MatrixKey = `${obs.authKind}:${dir}:${round.stateKind}`;
          const cell = matrixAccumulator.get(mKey) ?? {
            authMode: obs.authKind,
            direction: dir,
            connectionState: round.stateKind,
            passedRounds: 0,
            failedRounds: 0,
            unverifiedRounds: 0,
            maxT2MinusT0Sec: null,
            seenRoundKeys: new Set<string>(),
            seenEvidenceIds: new Set<string>(),
            seenTimeWindows: new Set<string>(),
          };

          const isDuplicateRound = cell.seenRoundKeys.has(roundKey);
          const isDuplicateEvidence = Boolean(evidenceKey) && cell.seenEvidenceIds.has(evidenceKey);
          const isDuplicateWindow =
            Boolean(timeWindowKey) && cell.seenTimeWindows.has(timeWindowKey);

          if (isDuplicateRound || isDuplicateEvidence || isDuplicateWindow) {
            duplicateRoundObservationsIgnored += 1;
            matrixAccumulator.set(mKey, cell);
            continue;
          }

          cell.seenRoundKeys.add(roundKey);
          if (evidenceKey) cell.seenEvidenceIds.add(evidenceKey);
          if (timeWindowKey) cell.seenTimeWindows.add(timeWindowKey);

          if (obsStatus === 'pass' && obs.apiRevokeSupported === 'supported' && d0.sec !== null) {
            cell.passedRounds += 1;
            cell.maxT2MinusT0Sec =
              cell.maxT2MinusT0Sec === null ? d0.sec : Math.max(cell.maxT2MinusT0Sec, d0.sec);
          } else if (obsStatus === 'fail') {
            cell.failedRounds += 1;
          } else {
            cell.unverifiedRounds += 1;
          }
          matrixAccumulator.set(mKey, cell);
        }
      }
    }

    const autoVerifiability: RevocationChannelCapability['autoVerifiability'] =
      worstStatus === 'pass' && latest.apiRevokeSupported === 'supported'
        ? 'confirmed_via_api_and_probe'
        : worstStatus === 'pass'
          ? 'manual_plus_probe_only'
          : 'unknown_inherent';

    channels[channelKey] = {
      channel: channelKey,
      authKind: latest.authKind,
      direction: latest.direction,
      applicable: true,
      apiRevokeSupported: latest.apiRevokeSupported,
      autoVerifiability,
      status: worstStatus,
      clientSideDisconnectOnly: anyClientOnly,
      timestampReversed: anyTimestampReversed,
      operatorPromptConfirmedAt: toIsoOrNull(repOperatorConfirmed),
      t0: toIsoOrNull(repT0),
      t1: toIsoOrNull(repT1),
      t2: anyTimestampReversed ? null : toIsoOrNull(repT2),
      t2MinusT0Sec: anyTimestampReversed ? null : worstT2MinusT0,
      t2MinusT1Sec: anyTimestampReversed ? null : worstT2MinusT1,
      maxResidualWindowSec: anyTimestampReversed ? null : worstT2MinusT0,
      evidenceNote: Array.from(new Set(notes)).join('；') || latest.evidenceNote,
      evidenceRefs: Array.from(new Set(refs)),
    };

    if (channelKey === 'active_sessions') {
      const anyReconnected = entries.some((e) => e.obs.reconnectedAfterDisconnect);
      const allServerDisconnected =
        entries.length > 0 &&
        entries.every(
          (e) => e.obs.serverInitiatedDisconnect && !e.obs.clientSideDisconnectOnly,
        );
      if (anyReconnected) {
        activeIdleDisconnectedOnRevoke = false;
      } else if (allServerDisconnected && !anyTimestampReversed) {
        activeIdleDisconnectedOnRevoke = true;
        activeIdleDisconnectLatencyMs =
          worstT2MinusT1 !== null ? Math.round(worstT2MinusT1 * 1000) : null;
      } else {
        activeIdleDisconnectedOnRevoke = 'unknown';
      }
    }

    evidenceRefs.push(
      `m4:${channelKey}:status=${worstStatus}:reversed=${anyTimestampReversed}:t2_t0=${
        anyTimestampReversed ? 'invalid_reversed' : (worstT2MinusT0 ?? 'unknown')
      }`,
    );
    assertions.push({
      id: `revocation.channel.${channelKey}`,
      module: 'revocation',
      status: worstStatus,
      evidenceRef: `m4:${channelKey}:${worstStatus}`,
      summary: `${channelKey} (${latest.authKind}/${latest.direction}): ${channels[channelKey].evidenceNote}`,
    });
  }

  // Derive full required coverageMatrix for every applicable (authMode x direction x idle/active)
  const applicableAuthModes: Array<'oauth' | 'app_password'> = [];
  if (channels.app_password.applicable) applicableAuthModes.push('app_password');
  if (channels.oauth_token.applicable) applicableAuthModes.push('oauth');

  const coverageMatrix: RevocationMatrixCell[] = [];
  for (const authMode of applicableAuthModes) {
    for (const direction of ['inbound', 'outbound'] as const) {
      for (const connectionState of ['idle', 'active'] as const) {
        const mKey: MatrixKey = `${authMode}:${direction}:${connectionState}`;
        const acc = matrixAccumulator.get(mKey);
        if (!acc) {
          coverageMatrix.push({
            authMode,
            direction,
            connectionState,
            applicable: true,
            passedRounds: 0,
            maxT2MinusT0Sec: null,
            status: 'unverified',
          });
        } else {
          const cellStatus: CapabilityTriState =
            acc.failedRounds > 0
              ? 'fail'
              : acc.passedRounds >= 3 &&
                  acc.unverifiedRounds === 0 &&
                  acc.maxT2MinusT0Sec !== null &&
                  acc.maxT2MinusT0Sec <= 60
                ? 'pass'
                : 'unverified';
          coverageMatrix.push({
            authMode,
            direction,
            connectionState,
            applicable: true,
            passedRounds: acc.passedRounds,
            maxT2MinusT0Sec: acc.maxT2MinusT0Sec,
            status: cellStatus,
          });
        }
      }
    }
  }

  if (duplicateRoundObservationsIgnored > 0) {
    evidenceRefs.push(`m4:duplicate_observations_ignored=${duplicateRoundObservationsIgnored}`);
  }

  const applicableList = Object.values(channels).filter((c) => c.applicable);
  const anyFail =
    totalNewPlatformActionsAfterT0 > 0 ||
    applicableList.some((c) => c.status === 'fail');
  const anyUnverified =
    applicableList.length === 0 ||
    applicableList.some((c) => c.status === 'unverified') ||
    maxT2MinusT0Sec === null ||
    sawAnyUnmeasuredPlatformActions;

  const overallStatus: CapabilityTriState = anyFail
    ? 'fail'
    : anyUnverified
      ? 'unverified'
      : 'pass';

  const platformStopZeroNewActionsAfterT0: CapabilityTriState =
    !sawAnyMeasuredPlatformActions || sawAnyUnmeasuredPlatformActions
      ? 'unverified'
      : totalNewPlatformActionsAfterT0 === 0
        ? 'pass'
        : 'fail';

  const section: RevocationCapabilitySection = {
    status: overallStatus,
    revokeMode,
    roundsCompleted: distinctRoundSignatures.size,
    duplicateRoundObservationsIgnored,
    coverageMatrix,
    platformStopZeroNewActionsAfterT0,
    t0PlatformStoppedAt: toIsoOrNull(globalT0Ms),
    t1ProviderRevokedAt: toIsoOrNull(globalT1Ms),
    t2MaxOldConnTerminatedAt: toIsoOrNull(globalT2Ms),
    maxT2MinusT0Sec,
    maxT2MinusT1Sec,
    activeIdleDisconnectedOnRevoke,
    activeIdleDisconnectLatencyMs,
    freshLoginRejectedImmediately,
    canIsolateBotFromHumanMailbox,
    canRevokeReadAccess,
    crossTenantLeakDetected,
    channels,
    evidenceRefs,
  };

  const matrixCompleteness = evaluateRevocationMatrixCompleteness(section);
  const pendingCount = applicableList.filter((c) => c.status !== 'pass').length;
  const allVerifiedWithinThreshold =
    overallStatus === 'pass' &&
    platformStopZeroNewActionsAfterT0 === 'pass' &&
    matrixCompleteness.completeAndPassed &&
    canRevokeReadAccess === 'pass' &&
    maxT2MinusT0Sec !== null &&
    maxT2MinusT0Sec <= 60;

  let stopBannerText: string;
  if (allVerifiedWithinThreshold) {
    stopBannerText = '已证实自动停用就绪（服务商撤权与旧连接终止均已核验）';
  } else if (stopOperationExecuted) {
    stopBannerText =
      pendingCount > 0
        ? `平台已暂停，服务商待核对（还有 ${pendingCount} 项待核对）`
        : '平台已暂停，服务商待核对';
  } else {
    stopBannerText =
      pendingCount > 0
        ? `尚未验证自动停用，停用时需管理员到邮箱后台核对（还有 ${pendingCount} 项待核对）`
        : '尚未验证自动停用，停用时需管理员到邮箱后台核对';
  }

  return {
    section,
    assertions,
    stopBannerText,
    neverClaimsAllStopped: !stopBannerText.includes('全部停用'),
  };
}

export interface RevocationTriggerOutcome {
  t1Ms: number | null;
  operatorPromptConfirmedAtMs?: number | null;
  providerAuditRecordPresent: boolean;
  apiRevokeSupported: RevocationChannelCapability['apiRevokeSupported'];
  note?: string;
}

export interface M4LiveRevocationProbeOptions {
  targetKind: ProbeTargetKind;
  revokeMode: RevokeMode;
  account: AccountEndpointConfig;
  caldav?: CalDavConfig;
  observeWindowMs?: number;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  rejectUnauthorized?: boolean;
  triggerRevocation: () => Promise<RevocationTriggerOutcome>;
  verifiedNewPlatformActionsAfterT0?: number | null;
  humanMailboxUsabilityVerified?: CapabilityTriState;
  botHumanIsolationVerified?: CapabilityTriState;
  readAccessRevokedVerified?: CapabilityTriState;
  forceRevokedCredentialReuse?: boolean;
}

export async function runM4RevocationProbe(
  options: M4LiveRevocationProbeOptions,
): Promise<EvaluateRevocationAuditResult> {
  const {
    targetKind,
    revokeMode,
    account,
    caldav,
    observeWindowMs = 5_000,
    connectTimeoutMs = 10_000,
    cmdTimeoutMs = 15_000,
    rejectUnauthorized = true,
    triggerRevocation,
    verifiedNewPlatformActionsAfterT0 = null,
    humanMailboxUsabilityVerified = 'unverified',
    botHumanIsolationVerified = 'unverified',
    readAccessRevokedVerified = 'unverified',
    forceRevokedCredentialReuse = false,
  } = options;

  if (targetKind === 'controlled_tenant' && forceRevokedCredentialReuse) {
    throw new PolicyViolationError(
      'CONTROLLED_TENANT_REVOKED_REUSE_FORBIDDEN',
      'Compliance violation: reusing revoked credentials to force read/write is strictly forbidden on controlled_tenant targets.',
    );
  }

  const idleClient = new MinimalImapClient({
    host: account.imapHost,
    port: account.imapPort,
    tls: account.imapTls,
    connectTimeoutMs,
    cmdTimeoutMs,
    rejectUnauthorized,
  });

  await idleClient.connect();
  const idleLogin = await idleClient.login(account.email, account.authSecret);
  if (idleLogin.status !== 'OK') {
    idleClient.destroy();
    throw new Error(`M4 IMAP IDLE login failed before revocation: ${idleLogin.statusLine}`);
  }
  try {
    await idleClient.examine('INBOX');
  } catch {
    await idleClient.sendId({ name: 'TorchLink-Spike', version: '0.1.0' });
    await idleClient.examine('INBOX');
  }

  const idleSession = await idleClient.enterIdle();

  const t0Ms = Date.now();
  const revokeOutcome = await triggerRevocation();

  const idleEvent = await idleSession.awaitEvent(observeWindowMs);
  await idleSession.stop();
  const idleServerDisconnected = idleEvent.type === 'bye' || idleEvent.type === 'closed';
  const idleT2Ms = idleServerDisconnected ? idleEvent.atMs : null;

  idleClient.destroy();

  let freshLoginRejectedImmediately: boolean | 'unknown' = 'unknown';
  let appPasswordT2Ms: number | null = idleT2Ms;
  let caldavRejected = false;
  let caldavT2Ms: number | null = null;

  if (targetKind === 'local_standard') {
    const freshClient = new MinimalImapClient({
      host: account.imapHost,
      port: account.imapPort,
      tls: account.imapTls,
      connectTimeoutMs,
      cmdTimeoutMs,
      rejectUnauthorized,
    });
    try {
      await freshClient.connect();
      const loginRes = await freshClient.login(account.email, account.authSecret);
      if (loginRes.status !== 'OK') {
        freshLoginRejectedImmediately = true;
        appPasswordT2Ms = Date.now();
      } else {
        freshLoginRejectedImmediately = false;
        appPasswordT2Ms = null;
      }
    } catch {
      freshLoginRejectedImmediately = true;
      appPasswordT2Ms = Date.now();
    } finally {
      freshClient.destroy();
    }

    if (caldav) {
      try {
        const auth = Buffer.from(`${caldav.username}:${caldav.secret}`, 'utf8').toString('base64');
        const resp = await fetch(caldav.baseUrl, {
          method: 'OPTIONS',
          headers: { Authorization: `Basic ${auth}` },
          signal: AbortSignal.timeout(cmdTimeoutMs),
        });
        if (resp.status === 401 || resp.status === 403) {
          caldavRejected = true;
          caldavT2Ms = Date.now();
        }
      } catch {
        caldavRejected = false;
      }
    }
  } else {
    freshLoginRejectedImmediately = 'unknown';
  }

  const observations: RevocationChannelObservation[] = [
    {
      channel: 'app_password',
      authKind: 'app_password',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: revokeOutcome.apiRevokeSupported,
      t0Ms,
      t1Ms: revokeOutcome.t1Ms,
      t2Ms: targetKind === 'local_standard' ? appPasswordT2Ms : idleT2Ms,
      operatorPromptConfirmedAtMs: revokeOutcome.operatorPromptConfirmedAtMs ?? null,
      serverInitiatedDisconnect:
        targetKind === 'local_standard'
          ? freshLoginRejectedImmediately === true
          : idleServerDisconnected,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: revokeOutcome.providerAuditRecordPresent,
      newPlatformActionsAfterT0: verifiedNewPlatformActionsAfterT0,
      evidenceNote:
        revokeOutcome.note ??
        (targetKind === 'controlled_tenant'
          ? '受控租户合规模式：仅被动观测断连与服务商撤权审计，未复用已撤凭据强行读写。'
          : freshLoginRejectedImmediately === true
            ? '本地靶机实测：撤权后旧凭据新建登录立即被拒绝。'
            : '本地靶机实测：撤权后旧凭据仍可登录或结果未知。'),
      evidenceRefs: [`m4:app_password:mode=${revokeMode}:target=${targetKind}`],
    },
    {
      channel: 'active_sessions',
      authKind: 'session',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: revokeOutcome.apiRevokeSupported,
      t0Ms,
      t1Ms: revokeOutcome.t1Ms,
      t2Ms: idleT2Ms,
      operatorPromptConfirmedAtMs: revokeOutcome.operatorPromptConfirmedAtMs ?? null,
      serverInitiatedDisconnect: idleServerDisconnected,
      clientSideDisconnectOnly: !idleServerDisconnected,
      providerAuditRecordPresent: revokeOutcome.providerAuditRecordPresent,
      newPlatformActionsAfterT0: verifiedNewPlatformActionsAfterT0,
      evidenceNote: idleServerDisconnected
        ? `服务端在观测窗内主动终止既有 IDLE 连接（event=${idleEvent.type}）。`
        : '观测窗内未观察到服务端主动终止既有 IDLE 连接，强制记 unverified。',
      evidenceRefs: [`m4:active_sessions:idle_event=${idleEvent.type}`],
    },
    {
      channel: 'post_mailbox_human_usability',
      authKind: 'human_mailbox',
      direction: 'management',
      applicable: true,
      apiRevokeSupported: humanMailboxUsabilityVerified === 'pass' ? 'supported' : 'unknown',
      t0Ms,
      t1Ms: humanMailboxUsabilityVerified === 'pass' ? revokeOutcome.t1Ms : null,
      t2Ms: humanMailboxUsabilityVerified === 'pass' ? revokeOutcome.t1Ms : null,
      operatorPromptConfirmedAtMs: revokeOutcome.operatorPromptConfirmedAtMs ?? null,
      serverInitiatedDisconnect: humanMailboxUsabilityVerified === 'pass',
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent:
        humanMailboxUsabilityVerified === 'pass' && revokeOutcome.providerAuditRecordPresent,
      newPlatformActionsAfterT0: verifiedNewPlatformActionsAfterT0,
      evidenceNote:
        humanMailboxUsabilityVerified === 'pass'
          ? '已通过独立人工邮箱只读健康探针确认岗位邮箱人工可用性未受损。'
          : '未执行独立人工账号健康探针，岗位邮箱人工可用性强制记 unverified（禁止硬编码通过）。',
      evidenceRefs: [`m4:human_usability:${humanMailboxUsabilityVerified}`],
    },
  ];

  if (caldav) {
    observations.push({
      channel: 'caldav_token',
      authKind: 'caldav',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: revokeOutcome.apiRevokeSupported,
      t0Ms,
      t1Ms: revokeOutcome.t1Ms,
      t2Ms: caldavT2Ms,
      operatorPromptConfirmedAtMs: revokeOutcome.operatorPromptConfirmedAtMs ?? null,
      serverInitiatedDisconnect: caldavRejected,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: revokeOutcome.providerAuditRecordPresent,
      newPlatformActionsAfterT0: verifiedNewPlatformActionsAfterT0,
      evidenceNote: caldavRejected
        ? '撤权后 CalDAV 返回 401/403。'
        : 'CalDAV 凭据撤权未实证，强制保持 unverified。',
      evidenceRefs: [`m4:caldav:rejected=${caldavRejected}`],
    });
  }

  return evaluateRevocationAudit({
    revokeMode,
    targetKind,
    rounds: [{ round: 1, stateKind: 'idle', observations }],
    canIsolateBotFromHumanMailbox: botHumanIsolationVerified,
    canRevokeReadAccess: readAccessRevokedVerified,
    freshLoginRejectedImmediately,
    stopOperationExecuted: true,
  });
}
