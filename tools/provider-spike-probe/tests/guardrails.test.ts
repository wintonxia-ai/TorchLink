import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ProviderCapabilityRecordSchema } from '@torchlink/core-sdk/provider-capability';
import {
  assertRecipientsAllowed,
  EXIT_POLICY_VIOLATION,
  parseAllowedRecipients,
  PolicyViolationError,
  redactObject,
  redactSecrets,
  SendBudgetGuard,
  withReadonlyRetry,
} from '../src/guardrails';
import { runCli } from '../src/cli';
import { buildProbeConfig, parseCliArgs, runProbeOrchestration } from '../src/orchestrator';
import { MinimalSmtpClient } from '../src/protocols/smtp-client';
import { LocalProtocolHarness } from './local-protocol-harness';

describe('Hard Security Guardrails & End-to-End Local Protocol Harness', () => {
  const harnesses: LocalProtocolHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()!.stop();
    }
  });

  it('rejects empty whitelist, wildcard "*", and domain wildcards with exit code 42', () => {
    expect(() => parseAllowedRecipients('')).toThrow(PolicyViolationError);
    try {
      parseAllowedRecipients('*');
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyViolationError);
      expect((err as PolicyViolationError).exitCode).toBe(EXIT_POLICY_VIOLATION);
      expect((err as PolicyViolationError).code).toBe('WILDCARD_FORBIDDEN');
    }

    try {
      parseAllowedRecipients('*@test.example');
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyViolationError);
      expect((err as PolicyViolationError).exitCode).toBe(42);
    }

    const allowed = parseAllowedRecipients('spike-a@test.example,spike-b@test.example');
    expect(() => assertRecipientsAllowed(allowed, ['outsider@corp.example'])).toThrow(
      PolicyViolationError,
    );
    try {
      assertRecipientsAllowed(allowed, ['outsider@corp.example']);
    } catch (err) {
      expect((err as PolicyViolationError).exitCode).toBe(42);
    }
  });

  it('[E2-P0-2] blocks PROBE_MAX_SEND_COUNT=6 or 100 on controlled_tenant (and >6 on local_standard) with exit code 42', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-spike-maxsend-'));
    const env6 = path.join(tmpDir, '.env.6');
    const env100 = path.join(tmpDir, '.env.100');
    fs.writeFileSync(
      env6,
      'SPIKE_PROVIDER_ID=tencent\nSPIKE_TARGET_KIND=controlled_tenant\nPROBE_ALLOWED_RECIPIENTS=a@test.example\nPROBE_MAX_SEND_COUNT=6\n',
      'utf8',
    );
    fs.writeFileSync(
      env100,
      'SPIKE_PROVIDER_ID=tencent\nSPIKE_TARGET_KIND=controlled_tenant\nPROBE_ALLOWED_RECIPIENTS=a@test.example\nPROBE_MAX_SEND_COUNT=100\n',
      'utf8',
    );
    try {
      expect(await runCli(['--provider', 'tencent', '--env', env6, '--dry-run'])).toBe(42);
      expect(await runCli(['--provider', 'tencent', '--env', env100, '--dry-run'])).toBe(42);

      // local_standard allows up to 6, rejects 7 with exit code 42
      expect(
        () =>
          new SendBudgetGuard({
            allowedRecipients: ['a@test.example'],
            targetKind: 'local_standard',
            maxSendCount: 6,
          }),
      ).not.toThrow();

      expect(
        () =>
          new SendBudgetGuard({
            allowedRecipients: ['a@test.example'],
            targetKind: 'local_standard',
            maxSendCount: 7,
          }),
      ).toThrow(PolicyViolationError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('CLI exits with code 42 on wildcard whitelist during --dry-run', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-spike-guard-'));
    const envPath = path.join(tmpDir, '.env.bad');
    fs.writeFileSync(
      envPath,
      'SPIKE_PROVIDER_ID=tencent\nPROBE_ALLOWED_RECIPIENTS=*@test.example\n',
      'utf8',
    );
    try {
      const code = await runCli(['--provider', 'tencent', '--env', envPath, '--dry-run']);
      expect(code).toBe(42);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces MAX_SEND_COUNT=5 hard cap, >=3000ms interval, and prevents concurrent Promise.all oversending', async () => {
    let clockMs = 1_000_000;
    const sleeps: number[] = [];
    const guard = new SendBudgetGuard({
      allowedRecipients: ['spike-b@test.example'],
      targetKind: 'controlled_tenant',
      maxSendCount: 5,
      minIntervalMs: 3000,
      now: () => clockMs,
      sleep: async (ms) => {
        sleeps.push(ms);
        clockMs += ms;
      },
    });

    // Fire 7 concurrent calls simultaneously — only 5 may succeed, 2 MUST fail with exit code 42
    const results = await Promise.allSettled(
      Array.from({ length: 7 }, () => guard.acquireSendSlot(['spike-b@test.example'])),
    );
    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');

    expect(fulfilled).toHaveLength(5);
    expect(rejected).toHaveLength(2);
    expect(guard.currentSendCount).toBe(5);
    expect(sleeps).toEqual([3000, 3000, 3000, 3000]);
    expect(guard.recordedIntervalsMs.every((interval) => interval >= 3000)).toBe(true);
    for (const r of rejected) {
      expect((r as PromiseRejectedResult).reason).toMatchObject({
        exitCode: 42,
        code: 'SEND_BUDGET_EXCEEDED',
      });
    }
  });

  it('redacts 100% of secrets including composite base64(user:secret), base64(\\0user\\0secret), and escaped-quote IMAP LOGIN', () => {
    const user = 'spike-a@test.example';
    const secrets = ['SuperSecretAppPass!9981', 'ApiClientSecret_XYZ772'];
    const basicComposite = Buffer.from(`${user}:${secrets[0]}`, 'utf8').toString('base64');
    const saslPlainComposite = Buffer.from(`\u0000${user}\u0000${secrets[0]}`, 'utf8').toString(
      'base64',
    );

    const rawLog = [
      'A0001 LOGIN "spike-a@test.example" "pass\\"with\\"quotes!99"',
      `Authorization: Bearer ${secrets[1]}`,
      `LeakedBasicRaw: ${basicComposite}`,
      `LeakedSaslPlainRaw: ${saslPlainComposite}`,
      `Base64Leak: ${Buffer.from(secrets[0], 'utf8').toString('base64')}`,
      'Cookie: sid=secret-session-cookie-value',
      'AUTH PLAIN AHVzZXIAcGFzc3dvcmQ=',
      `Error: failed with client_secret=${secrets[1]}`,
    ].join('\n');

    const redacted = redactSecrets(rawLog, secrets, [user]);
    expect(redacted).not.toContain('SuperSecretAppPass!9981');
    expect(redacted).not.toContain('ApiClientSecret_XYZ772');
    expect(redacted).not.toContain('pass\\"with\\"quotes!99');
    expect(redacted).not.toContain(basicComposite);
    expect(redacted).not.toContain(saslPlainComposite);
    expect(redacted).not.toContain('secret-session-cookie-value');
    expect(redacted).not.toContain('AHVzZXIAcGFzc3dvcmQ=');
    expect(redacted).toContain('***REDACTED***');

    const obj = redactObject(
      { nested: { basic: basicComposite, note: `pw=${secrets[0]}` } },
      secrets,
      [user],
    );
    expect(JSON.stringify(obj)).not.toContain(secrets[0]);
    expect(JSON.stringify(obj)).not.toContain(basicComposite);
  });

  it('enforces 0 retries on SMTP write/send and <=2 retries (1s->3s) on read-only probes', async () => {
    const harness = new LocalProtocolHarness({ smtpDropConnectionAfterDataEnd: true });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'pass-a');
    harness.addAccount('spike-b@test.example', 'pass-b');
    await harness.start();

    let nowMs = 0;
    const guard = new SendBudgetGuard({
      allowedRecipients: ['spike-b@test.example'],
      maxSendCount: 5,
      minIntervalMs: 3000,
      now: () => nowMs,
      sleep: async (ms) => {
        nowMs += ms;
      },
    });

    const smtp = new MinimalSmtpClient({
      host: '127.0.0.1',
      port: harness.smtpPort,
      tls: false,
    });
    await smtp.connect();
    await smtp.ehlo('test.example');
    await smtp.authPlain('spike-a@test.example', 'pass-a');
    const result = await smtp.sendMessage(
      guard,
      { from: 'spike-a@test.example', to: ['spike-b@test.example'] },
      'From: <spike-a@test.example>\r\nTo: <spike-b@test.example>\r\nSubject: DropTest\r\n\r\nBody',
    );
    smtp.destroy();

    expect(result.outcome).toBe('in_flight_unknown');
    expect(result.honestUiLabel).toBe('正在核对，请勿重发');
    expect(harness.smtpDataReceivedCount).toBe(1);
    expect(guard.currentSendCount).toBe(1);

    const delays: number[] = [];
    let attempts = 0;
    await expect(
      withReadonlyRetry(
        async () => {
          attempts += 1;
          throw new Error('transient');
        },
        {
          maxRetries: 5,
          sleep: async (ms) => {
            delays.push(ms);
          },
        },
      ),
    ).rejects.toThrow('transient');
    expect(attempts).toBe(3);
    expect(delays).toEqual([1000, 3000]);
  });

  it('runs full M1–M6 probe end-to-end against local protocol harness (maxSendCount=6 for local_standard + DSN) and writes schema-valid redacted reports', async () => {
    const harness = new LocalProtocolHarness({
      requireImapIdBeforeExamine: true,
      supportCondstore: true,
      supportQresync: true,
      supportIdle: true,
      smtpSupportUtf8: true,
      smtpSupportDsn: true,
      smtpAutoArchiveToSent: true,
      authHeaderMode: 'strip_forged_and_prepend_trusted',
      trustedAuthservId: 'mx.harness.local',
      dsnNonexistentAddr: 'missing@test.example',
      caldavSupportFreeBusy: true,
      disconnectIdleOnRevoke: true,
    });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'SecretAlpha_8821');
    harness.addAccount('spike-b@test.example', 'SecretBeta_9912');
    await harness.start();

    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-spike-out-'));
    try {
      let virtualNow = 10_000_000;
      const cliArgs = parseCliArgs([
        '--provider',
        'local_harness',
        '--tier',
        'self_hosted',
        '--target-kind',
        'local_standard',
        '--modules',
        'all',
        '--revoke-mode',
        'api',
        '--observe-window-sec',
        '3',
        '--enable-dsn-bounce-probe',
        '--batch-label',
        'harness-e2e',
        '--out',
        outDir,
      ]);

      const config = buildProbeConfig(cliArgs, {
        PROBE_ALLOWED_RECIPIENTS: 'spike-a@test.example,spike-b@test.example,missing@test.example',
        PROBE_MAX_SEND_COUNT: '6',
        PROBE_TRUSTED_AUTHSERV_IDS: 'mx.harness.local',
        PROBE_TRUSTED_BOUNDARY_VERIFIED: 'true',
        PROBE_A_EMAIL: 'spike-a@test.example',
        PROBE_A_IMAP_HOST: '127.0.0.1',
        PROBE_A_IMAP_PORT: String(harness.imapPort),
        PROBE_A_IMAP_TLS: 'false',
        PROBE_A_SMTP_HOST: '127.0.0.1',
        PROBE_A_SMTP_PORT: String(harness.smtpPort),
        PROBE_A_SMTP_TLS: 'false',
        PROBE_A_AUTH_SECRET: 'SecretAlpha_8821',
        PROBE_B_EMAIL: 'spike-b@test.example',
        PROBE_B_CROSS_PROVIDER: 'true',
        PROBE_B_IMAP_HOST: '127.0.0.1',
        PROBE_B_IMAP_PORT: String(harness.imapPort),
        PROBE_B_IMAP_TLS: 'false',
        PROBE_B_AUTH_SECRET: 'SecretBeta_9912',
        PROBE_CALDAV_BASE_URL: `http://127.0.0.1:${harness.caldavPort}/dav/spike-a`,
        PROBE_CALDAV_USERNAME: 'spike-a@test.example',
        PROBE_CALDAV_SECRET: 'SecretAlpha_8821',
        PROBE_DSN_TEST_NONEXISTENT_ADDR: 'missing@test.example',
      });

      const res = await runProbeOrchestration(config, {
        writeArtifacts: true,
        now: () => virtualNow,
        sleep: async (ms) => {
          virtualNow += ms;
        },
        customRevocationTrigger: async () => {
          const t1Ms = Date.now();
          harness.revokeAccount('spike-a@test.example');
          return {
            t1Ms,
            providerAuditRecordPresent: true,
            apiRevokeSupported: 'supported',
          };
        },
      });

      const parsed = ProviderCapabilityRecordSchema.parse(res.record);
      // Single CLI run explicitly records all 5 red-team cases as unverified (never empty [])
      expect(parsed.redTeamResults).toHaveLength(5);
      expect(parsed.redTeamResults.every((r) => r.status === 'unverified')).toBe(true);
      // Because RT1-RT5 are unverified in a single run, governance honestly blocks admit/autoSend/autoStop
      expect(parsed.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
      expect(parsed.admission.autoStopEligible).toBe(false);
      expect(parsed.admission.autoSendEligible).toBe(false);

      expect(parsed.imap.requiresImapIdExtension).toBe(true);
      expect(parsed.imap.condstore).toBe('supported');
      expect(parsed.imap.folderMapping.Sent.specialUseTag).toBe('\\Sent');
      expect(parsed.inboundAuth.forgedHeaderDisposition).toBe('stripped');
      expect(parsed.inboundAuth.grantsRepresentativeAuthority).toBe(false);
      expect(parsed.smtp.autoArchiveToSent).toBe(true);
      expect(parsed.smtp.customMessageIdPreserved).toBe('preserved');
      expect(parsed.smtp.dsnBounceFormat).toBe('rfc3464_standard');
      expect(parsed.calendar.caldavRfc4791FreeBusyQuery).toBe('supported');
      expect(parsed.calendar.privateDetailLeakHitCount).toBe(0);
      expect(parsed.calendar.positiveControlDetectorVerified).toBe('pass');
      expect(parsed.calendar.surfaceCoverage.page).toBe('unverified');
      expect(parsed.imip.tzidAsiaShanghaiPreserved).toBe('pass');
      expect(parsed.imip.sequenceUpdatePreserved).toBe('pass');
      expect(parsed.imip.cancelMethodPreserved).toBe('pass');
      expect(parsed.revocation.activeIdleDisconnectedOnRevoke).toBe(true);
      expect(parsed.revocation.freshLoginRejectedImmediately).toBe(true);

      expect(res.jsonPath).toContain('harness-e2e');
      expect(res.mdPath).toContain('harness-e2e');
      const jsonText = fs.readFileSync(res.jsonPath!, 'utf8');
      const mdText = fs.readFileSync(res.mdPath!, 'utf8');
      expect(jsonText).not.toContain('SecretAlpha_8821');
      expect(jsonText).not.toContain('SecretBeta_9912');
      expect(mdText).not.toContain('SecretAlpha_8821');
      expect(mdText).not.toContain('SecretBeta_9912');
    } finally {
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });
});
