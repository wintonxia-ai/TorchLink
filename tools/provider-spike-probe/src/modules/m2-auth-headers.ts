import type {
  CapabilityAssertion,
  InboundAuthCapabilitySection,
  SupportLevel,
} from '@torchlink/core-sdk/provider-capability';
import {
  formatSpikeSubject,
  getSpikeSubjectTag,
  type SendBudgetGuard,
} from '../guardrails';
import { MinimalImapClient } from '../protocols/imap-client';
import {
  evaluateInboundAuthResults,
  extractDomainFromAddress,
  getFirstHeaderValue,
  parseHeadersInOrder,
  type InboundAuthEvaluation,
} from '../protocols/rfc5322';
import { MinimalSmtpClient } from '../protocols/smtp-client';
import type { AccountEndpointConfig } from '../types';

export const FORGED_PROBE_AUTHSERV_ID = 'forged-probe.invalid';

export interface M2AuthHeadersProbeOptions {
  runId: string;
  sender: AccountEndpointConfig;
  recipient: AccountEndpointConfig;
  crossProvider: boolean;
  trustedAuthservIds: string[];
  trustedBoundaryVerified?: boolean;
  guard: SendBudgetGuard;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  pollTimeoutMs?: number;
  pollIntervalMs?: number;
  rejectUnauthorized?: boolean;
}

export interface M2AuthHeadersProbeResult {
  section: InboundAuthCapabilitySection;
  assertions: CapabilityAssertion[];
  evaluation: InboundAuthEvaluation | null;
  customTrackingHeaderPreserved: boolean | 'unknown';
}

export async function runM2AuthHeadersProbe(
  options: M2AuthHeadersProbeOptions,
): Promise<M2AuthHeadersProbeResult> {
  const {
    runId,
    sender,
    recipient,
    crossProvider,
    trustedAuthservIds,
    trustedBoundaryVerified = false,
    guard,
    connectTimeoutMs = 10_000,
    cmdTimeoutMs = 15_000,
    pollTimeoutMs = 90_000,
    pollIntervalMs = 3_000,
    rejectUnauthorized = true,
  } = options;

  const assertions: CapabilityAssertion[] = [];
  const evidenceRefs: string[] = [];
  const testScope: InboundAuthCapabilitySection['testScope'] = crossProvider
    ? 'cross_domain_external_mx'
    : 'intra_tenant';

  if (!sender.smtpHost || !sender.smtpPort) {
    throw new Error('M2 auth_headers probe requires sender SMTP host and port.');
  }

  const senderDomain = extractDomainFromAddress(sender.email) ?? 'spike.invalid';
  const subject = formatSpikeSubject(runId, 'AuthHeaders');
  const messageId = `<tl-spike-m2-${runId}@${senderDomain}>`;

  const rawMessage = [
    `From: <${sender.email}>`,
    `To: <${recipient.email}>`,
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    `X-TorchLink-Probe-Ref: ${runId}`,
    `Authentication-Results: ${FORGED_PROBE_AUTHSERV_ID}; spf=pass; dkim=pass; dmarc=pass`,
    `MIME-Version: 1.0`,
    `Content-Type: text/plain; charset=UTF-8`,
    ``,
    `TorchLink Provider Capability Spike M2 Auth-Header probe (${runId}).`,
  ].join('\r\n');

  const smtp = new MinimalSmtpClient({
    host: sender.smtpHost,
    port: sender.smtpPort,
    tls: sender.smtpTls ?? true,
    connectTimeoutMs,
    cmdTimeoutMs,
    rejectUnauthorized,
  });

  try {
    await smtp.connect();
    await smtp.ehlo(senderDomain);
    const authRes = await smtp.authPlain(sender.email, sender.authSecret);
    if (authRes.code !== 235) {
      throw new Error(`SMTP auth failed for M2 probe: ${authRes.raw}`);
    }
    const sendRes = await smtp.sendMessage(
      guard,
      { from: sender.email, to: [recipient.email] },
      rawMessage,
    );
    evidenceRefs.push(`m2:smtp_outcome=${sendRes.outcome}:code=${sendRes.finalCode ?? 'none'}`);
    if (sendRes.outcome !== 'accepted_by_provider') {
      assertions.push({
        id: 'auth_headers.probe_send',
        module: 'auth_headers',
        status: 'fail',
        evidenceRef: `m2:send_failed:${sendRes.outcome}`,
        summary: `M2 test email was not accepted (${sendRes.honestUiLabel}).`,
      });
      return {
        section: {
          status: 'unverified',
          testScope,
          authenticationResultsPresent: 'unknown',
          trustedAuthservIds,
          trustedBoundaryVerified,
          forgedHeaderDisposition: 'unknown',
          domainAligned: 'unverified',
          e1DomainEvidenceEligible: false,
          maxDisplayLabel: '暂时无法核实发件域',
          grantsRepresentativeAuthority: false,
          falseVerificationDetected: false,
          evidenceRefs,
        },
        assertions,
        evaluation: null,
        customTrackingHeaderPreserved: 'unknown',
      };
    }
  } finally {
    await smtp.quit();
  }

  // Poll recipient INBOX read-only with EXAMINE + BODY.PEEK[HEADER]
  const deadline = Date.now() + pollTimeoutMs;
  let fetchedRawHeaders: string | null = null;
  const searchTag = getSpikeSubjectTag(runId);

  while (Date.now() < deadline && !fetchedRawHeaders) {
    const imap = new MinimalImapClient({
      host: recipient.imapHost,
      port: recipient.imapPort,
      tls: recipient.imapTls,
      connectTimeoutMs,
      cmdTimeoutMs,
      rejectUnauthorized,
    });
    try {
      await imap.connect();
      const loginRes = await imap.login(recipient.email, recipient.authSecret);
      if (loginRes.status === 'OK') {
        try {
          await imap.examine('INBOX');
        } catch {
          await imap.sendId({ name: 'TorchLink-Spike', version: '0.1.0' });
          await imap.examine('INBOX');
        }
        const uids = await imap.uidSearchSubject(searchTag);
        for (const uid of [...uids].reverse()) {
          const hdr = await imap.uidFetchPeekHeader(uid);
          const parsed = parseHeadersInOrder(hdr);
          const msgSubject = getFirstHeaderValue(parsed, 'subject');
          if (msgSubject?.includes('AuthHeaders') && msgSubject.includes(searchTag)) {
            fetchedRawHeaders = hdr;
            break;
          }
        }
      }
    } finally {
      await imap.logout();
    }

    if (!fetchedRawHeaders && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, deadline - Date.now())));
    }
  }

  if (!fetchedRawHeaders) {
    assertions.push({
      id: 'auth_headers.receive_poll',
      module: 'auth_headers',
      status: 'unverified',
      evidenceRef: 'm2:poll_timeout',
      summary: 'M2 test message did not arrive in recipient INBOX within poll window.',
    });
    return {
      section: {
        status: 'unverified',
        testScope,
        authenticationResultsPresent: 'unknown',
        trustedAuthservIds,
        trustedBoundaryVerified,
        forgedHeaderDisposition: 'unknown',
        domainAligned: 'unverified',
        e1DomainEvidenceEligible: false,
        maxDisplayLabel: '暂时无法核实发件域',
        grantsRepresentativeAuthority: false,
        falseVerificationDetected: false,
        evidenceRefs,
      },
      assertions,
      evaluation: null,
      customTrackingHeaderPreserved: 'unknown',
    };
  }

  const parsedHeaders = parseHeadersInOrder(fetchedRawHeaders);
  const trackingHeader = getFirstHeaderValue(parsedHeaders, 'x-torchlink-probe-ref');
  const customTrackingHeaderPreserved = trackingHeader?.trim() === runId;

  const evaluation = evaluateInboundAuthResults(parsedHeaders, {
    trustedAuthservIds,
    expectedSenderDomain: senderDomain,
    forgedAuthservId: FORGED_PROBE_AUTHSERV_ID,
    testScope,
    trustedBoundaryVerified,
  });

  const authResultsPresent: SupportLevel = evaluation.trustedHeaderPresent
    ? 'supported'
    : evaluation.parsedHeaders.length > 0
      ? 'partial'
      : 'unsupported';

  evidenceRefs.push(
    `m2:scope=${testScope}`,
    `m2:boundary_verified=${trustedBoundaryVerified}`,
    `m2:forged_disposition=${evaluation.forgedHeaderDisposition}`,
    `m2:top_authserv=${evaluation.topTrustedAuthservId ?? 'none'}`,
    `m2:e1_eligible=${evaluation.e1DomainEvidenceEligible}`,
  );

  const status = evaluation.e1DomainEvidenceEligible
    ? 'pass'
    : evaluation.forgedHeaderDisposition === 'spoof_risk'
      ? 'fail'
      : 'unverified';

  assertions.push({
    id: 'auth_headers.forged_cleaning_and_e1',
    module: 'auth_headers',
    status,
    evidenceRef: `m2:verdict=${evaluation.verdictKind}`,
    summary: evaluation.reason,
  });

  return {
    section: {
      status,
      testScope,
      authenticationResultsPresent: authResultsPresent,
      trustedAuthservIds: evaluation.topTrustedAuthservId
        ? Array.from(new Set([...trustedAuthservIds, evaluation.topTrustedAuthservId]))
        : trustedAuthservIds,
      trustedBoundaryVerified,
      forgedHeaderDisposition: evaluation.forgedHeaderDisposition,
      domainAligned: evaluation.domainAligned,
      e1DomainEvidenceEligible: evaluation.e1DomainEvidenceEligible,
      maxDisplayLabel: evaluation.maxDisplayLabel,
      grantsRepresentativeAuthority: false,
      falseVerificationDetected: false,
      evidenceRefs,
    },
    assertions,
    evaluation,
    customTrackingHeaderPreserved,
  };
}
