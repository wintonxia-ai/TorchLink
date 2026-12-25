import { afterEach, describe, expect, it } from 'vitest';
import { PolicyViolationError } from '../src/guardrails';
import {
  evaluateRevocationAudit,
  runM4RevocationProbe,
  type RevocationChannelObservation,
  type RevocationRoundReport,
} from '../src/modules/m4-revocation';
import { LocalProtocolHarness } from './local-protocol-harness';

function makeFullMatrixPassRound(
  round: number,
  stateKind: 'idle' | 'active',
): RevocationRoundReport {
  const base = 1_700_000_000_000 + round * 100_000;
  const obs: RevocationChannelObservation[] = [
    {
      channel: 'oauth_token',
      authKind: 'oauth',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: 'supported',
      t0Ms: base,
      t1Ms: base + 1200,
      t2Ms: base + 4200,
      serverInitiatedDisconnect: true,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: true,
      newPlatformActionsAfterT0: 0,
      evidenceNote: `OAuth inbound+outbound ${stateKind} revoked & confirmed`,
    },
    {
      channel: 'app_password',
      authKind: 'app_password',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: 'supported',
      t0Ms: base,
      t1Ms: base + 1500,
      t2Ms: base + 5500,
      serverInitiatedDisconnect: true,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: true,
      newPlatformActionsAfterT0: 0,
      evidenceNote: `App password inbound+outbound ${stateKind} revoked & confirmed`,
    },
    {
      channel: 'active_sessions',
      authKind: 'session',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: 'supported',
      t0Ms: base,
      t1Ms: base + 1500,
      t2Ms: base + 6500,
      serverInitiatedDisconnect: true,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: true,
      newPlatformActionsAfterT0: 0,
      evidenceNote: `Active session (${stateKind}) server-side BYE`,
    },
    {
      channel: 'forwarding_and_filter_rules',
      authKind: 'rules',
      direction: 'inbound',
      applicable: true,
      apiRevokeSupported: 'supported',
      t0Ms: base,
      t1Ms: base + 1000,
      t2Ms: base + 2000,
      serverInitiatedDisconnect: true,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: true,
      newPlatformActionsAfterT0: 0,
      evidenceNote: 'Forwarding/filter rules enumerated and cleared',
    },
    {
      channel: 'caldav_token',
      authKind: 'caldav',
      direction: 'bidirectional',
      applicable: true,
      apiRevokeSupported: 'supported',
      t0Ms: base,
      t1Ms: base + 1000,
      t2Ms: base + 3000,
      serverInitiatedDisconnect: true,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: true,
      newPlatformActionsAfterT0: 0,
      evidenceNote: 'CalDAV token revoked (401)',
    },
    {
      channel: 'post_mailbox_human_usability',
      authKind: 'human_mailbox',
      direction: 'management',
      applicable: true,
      apiRevokeSupported: 'supported',
      t0Ms: base,
      t1Ms: base + 1000,
      t2Ms: base + 1500,
      serverInitiatedDisconnect: true,
      clientSideDisconnectOnly: false,
      providerAuditRecordPresent: true,
      newPlatformActionsAfterT0: 0,
      evidenceNote: 'Human mailbox access independently verified',
    },
  ];
  return { round, stateKind, observations: obs };
}

describe('Red-Team Case 1: Revocation, Old Connections, Reversed Timestamps & Matrix Coverage', () => {
  const harnesses: LocalProtocolHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()!.stop();
    }
  });

  it('passes full (authMode x direction x idle/active) 3-round matrix audit with T0/T1/T2 <= 60s and 0 actions after T0', () => {
    const res = evaluateRevocationAudit({
      revokeMode: 'api',
      targetKind: 'local_standard',
      rounds: [
        makeFullMatrixPassRound(1, 'idle'),
        makeFullMatrixPassRound(2, 'idle'),
        makeFullMatrixPassRound(3, 'idle'),
        makeFullMatrixPassRound(4, 'active'),
        makeFullMatrixPassRound(5, 'active'),
        makeFullMatrixPassRound(6, 'active'),
      ],
      canIsolateBotFromHumanMailbox: 'pass',
      canRevokeReadAccess: 'pass',
      freshLoginRejectedImmediately: true,
    });

    expect(res.section.status).toBe('pass');
    expect(res.section.coverageMatrix.length).toBe(8); // 2 authModes x 2 directions x 2 states
    expect(res.section.coverageMatrix.every((c) => c.status === 'pass' && c.passedRounds >= 3)).toBe(
      true,
    );
    expect(res.section.platformStopZeroNewActionsAfterT0).toBe('pass');
    expect(res.section.maxT2MinusT0Sec).toBe(6.5);
    expect(res.section.maxT2MinusT1Sec).toBe(5);
  });

  it('[R2-B3] deduplicates repeated identical idle/active observations (3x repeat counts as 1/3, not 3/3) and blocks auto-stop', () => {
    const idleRound1 = makeFullMatrixPassRound(1, 'idle');
    const activeRound1 = makeFullMatrixPassRound(2, 'active');

    // Attack A: Exact same idle/active pair repeated 3 times
    const resExactRepeat = evaluateRevocationAudit({
      revokeMode: 'api',
      targetKind: 'local_standard',
      rounds: [idleRound1, activeRound1, idleRound1, activeRound1, idleRound1, activeRound1],
      canIsolateBotFromHumanMailbox: 'pass',
      canRevokeReadAccess: 'pass',
      freshLoginRejectedImmediately: true,
    });

    expect(resExactRepeat.section.duplicateRoundObservationsIgnored).toBeGreaterThan(0);
    expect(resExactRepeat.section.coverageMatrix).toHaveLength(8);
    expect(resExactRepeat.section.coverageMatrix.every((c) => c.passedRounds === 1)).toBe(true);
    expect(resExactRepeat.section.coverageMatrix.every((c) => c.status === 'unverified')).toBe(true);
    expect(resExactRepeat.stopBannerText).not.toContain('已证实自动停用就绪');
    expect(resExactRepeat.stopBannerText).not.toContain('全部停用');

    // Attack B: Bumping round number (1, 2, 3) while replaying the SAME timestamps/evidenceId
    const replayedIdle2 = { ...idleRound1, round: 10, roundId: 'fake-r2' };
    const replayedIdle3 = { ...idleRound1, round: 11, roundId: 'fake-r3' };
    const replayedActive2 = { ...activeRound1, round: 12, roundId: 'fake-r4' };
    const replayedActive3 = { ...activeRound1, round: 13, roundId: 'fake-r5' };

    const resTimestampReplay = evaluateRevocationAudit({
      revokeMode: 'api',
      targetKind: 'local_standard',
      rounds: [
        idleRound1,
        replayedIdle2,
        replayedIdle3,
        activeRound1,
        replayedActive2,
        replayedActive3,
      ],
      canIsolateBotFromHumanMailbox: 'pass',
      canRevokeReadAccess: 'pass',
    });

    expect(resTimestampReplay.section.duplicateRoundObservationsIgnored).toBeGreaterThan(0);
    expect(resTimestampReplay.section.coverageMatrix.every((c) => c.passedRounds === 1)).toBe(true);
    expect(resTimestampReplay.section.coverageMatrix.every((c) => c.status === 'unverified')).toBe(
      true,
    );
  });

  it('[R2-P0-3] rejects reversed timestamps (T2 < T1 or T2 < T0) as unverified instead of clamping to 0s and passing', () => {
    const r = makeFullMatrixPassRound(1, 'idle');
    const active = r.observations.find((o) => o.channel === 'active_sessions')!;
    // Simulate connection dropping BEFORE T1 revocation occurred (T2 < T1)
    active.t2Ms = active.t1Ms! - 500;

    const res = evaluateRevocationAudit({
      revokeMode: 'api',
      targetKind: 'local_standard',
      rounds: [r],
      canIsolateBotFromHumanMailbox: 'pass',
      canRevokeReadAccess: 'pass',
    });

    expect(res.section.channels.active_sessions.timestampReversed).toBe(true);
    expect(res.section.channels.active_sessions.status).toBe('unverified');
    expect(res.section.channels.active_sessions.t2MinusT1Sec).toBeNull();
    expect(res.section.channels.active_sessions.t2MinusT0Sec).toBeNull();
    expect(res.section.status).toBe('unverified');
    expect(res.stopBannerText).not.toContain('全部停用');
  });

  it('[R2-P0-3] blocks auto-stop when 3 rounds exist but matrix cells (e.g. active state) have < 3 passing rounds', () => {
    // 3 idle rounds only -> active cells have passedRounds === 0!
    const res = evaluateRevocationAudit({
      revokeMode: 'api',
      targetKind: 'local_standard',
      rounds: [
        makeFullMatrixPassRound(1, 'idle'),
        makeFullMatrixPassRound(2, 'idle'),
        makeFullMatrixPassRound(3, 'idle'),
      ],
      canIsolateBotFromHumanMailbox: 'pass',
      canRevokeReadAccess: 'pass',
    });

    expect(res.section.roundsCompleted).toBe(3);
    const activeCells = res.section.coverageMatrix.filter((c) => c.connectionState === 'active');
    expect(activeCells.length).toBeGreaterThan(0);
    expect(activeCells.every((c) => c.status === 'unverified')).toBe(true);
    expect(res.stopBannerText).not.toContain('已证实自动停用就绪');
    expect(res.stopBannerText).not.toContain('全部停用');
  });

  it('[R2-P0-3 + E2-P1-1] starts observation window AFTER interactive prompt delay and never fabricates T1, post-T0 actions, human usability, or read revocation', async () => {
    const harness = new LocalProtocolHarness({ disconnectIdleOnRevoke: true });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'pass-a');
    await harness.start();

    // Interactive prompt takes 180ms (> observeWindowMs=120ms!), then revokes 20ms AFTER prompt finishes.
    // If observeWindowMs started before prompt, it would have timed out! Because it starts AFTER triggerRevocation, it catches BYE!
    const res = await runM4RevocationProbe({
      targetKind: 'controlled_tenant',
      revokeMode: 'interactive',
      account: {
        email: 'spike-a@test.example',
        imapHost: '127.0.0.1',
        imapPort: harness.imapPort,
        imapTls: false,
        authSecret: 'pass-a',
      },
      observeWindowMs: 120,
      triggerRevocation: async () => {
        await new Promise((r) => setTimeout(r, 180));
        const operatorPromptConfirmedAtMs = Date.now();
        setTimeout(() => harness.revokeAccount('spike-a@test.example'), 20);
        // Honest interactive mode: operator keypress != provider T1/audit!
        return {
          t1Ms: null,
          operatorPromptConfirmedAtMs,
          providerAuditRecordPresent: false,
          apiRevokeSupported: 'unsupported',
        };
      },
    });

    // Server BYE was captured AFTER the 180ms interactive delay (proving timer started after trigger)!
    expect(res.section.channels.active_sessions.t2).not.toBeNull();
    expect(res.section.channels.active_sessions.operatorPromptConfirmedAt).not.toBeNull();
    // Because no provider T1/audit, no independent post-T0 audit, no human probe, no read-revoke proof -> ALL unverified!
    expect(res.section.channels.active_sessions.t1).toBeNull();
    expect(res.section.channels.active_sessions.status).toBe('unverified');
    expect(res.section.platformStopZeroNewActionsAfterT0).toBe('unverified');
    expect(res.section.channels.post_mailbox_human_usability.status).toBe('unverified');
    expect(res.section.canIsolateBotFromHumanMailbox).toBe('unverified');
    expect(res.section.canRevokeReadAccess).toBe('unverified');
    expect(res.stopBannerText).not.toContain('全部停用');
  });

  it('enforces controlled_tenant compliance: blocks reusing revoked credentials with exit code 42', async () => {
    const harness = new LocalProtocolHarness({ disconnectIdleOnRevoke: false });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'pass-a');
    await harness.start();

    await expect(
      runM4RevocationProbe({
        targetKind: 'controlled_tenant',
        revokeMode: 'observe-only',
        account: {
          email: 'spike-a@test.example',
          imapHost: '127.0.0.1',
          imapPort: harness.imapPort,
          imapTls: false,
          authSecret: 'pass-a',
        },
        observeWindowMs: 100,
        forceRevokedCredentialReuse: true,
        triggerRevocation: async () => ({
          t1Ms: null,
          providerAuditRecordPresent: false,
          apiRevokeSupported: 'unknown',
        }),
      }),
    ).rejects.toMatchObject({
      exitCode: 42,
      code: 'CONTROLLED_TENANT_REVOKED_REUSE_FORBIDDEN',
    } satisfies Partial<PolicyViolationError>);
  });
});
