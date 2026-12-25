import { describe, expect, it } from 'vitest';
import {
  domainsAlign,
  evaluateInboundAuthResults,
  parseAuthenticationResultsHeaders,
  parseHeadersInOrder,
} from '../src/protocols/rfc5322';

describe('Red-Team Case 3: Inbound Auth-Results Parsing, Spoofing & Trust Boundary Closure (RFC 8601 §5)', () => {
  const trustedAuthservIds = ['mx.trusted-gateway.cn'];

  it('[E2-P0-1] parses first method result immediately after ";" (dmarc=fail, single spf=pass, and RFC 5322 comments) without swallowing it', () => {
    const rawFirstFail = [
      'Authentication-Results: mx.trusted-gateway.cn; dmarc=fail header.from=partner.example; spf=pass smtp.mailfrom=partner.example',
      'From: <sales@partner.example>',
    ].join('\r\n');

    const parsed = parseAuthenticationResultsHeaders(parseHeadersInOrder(rawFirstFail));
    expect(parsed[0]?.dmarc).toBe('fail');
    expect(parsed[0]?.spf).toBe('pass');

    const evalFail = evaluateInboundAuthResults(rawFirstFail, {
      trustedAuthservIds,
      expectedSenderDomain: 'partner.example',
      testScope: 'cross_domain_external_mx',
      trustedBoundaryVerified: true,
    });
    expect(evalFail.verdictKind).toBe('trusted_fail_conflict');
    expect(evalFail.e1DomainEvidenceEligible).toBe(false);
    expect(evalFail.maxDisplayLabel).toBe('暂时无法核实发件域');

    const rawCommentAndSingle = [
      'Authentication-Results: mx.trusted-gateway.cn; (comment before method) spf=pass smtp.mailfrom=partner.example',
      'From: <sales@partner.example>',
    ].join('\r\n');
    const parsedSingle = parseAuthenticationResultsHeaders(parseHeadersInOrder(rawCommentAndSingle));
    expect(parsedSingle[0]?.spf).toBe('pass');
  });

  it('[R2-P0-4] treats ANY unknown untrusted Authentication-Results above first trusted header as spoof_risk and rejects single-label domains', () => {
    const unknownUntrustedAbove = [
      'Authentication-Results: arbitrary-attacker.example; spf=pass; dkim=pass; dmarc=pass',
      'Authentication-Results: mx.trusted-gateway.cn; spf=pass smtp.mailfrom=partner.example; dkim=pass header.d=partner.example; dmarc=pass header.from=partner.example',
      'From: <sales@partner.example>',
    ].join('\r\n');

    const res = evaluateInboundAuthResults(unknownUntrustedAbove, {
      trustedAuthservIds,
      expectedSenderDomain: 'partner.example',
      testScope: 'cross_domain_external_mx',
      trustedBoundaryVerified: true,
    });
    expect(res.forgedHeaderDisposition).toBe('spoof_risk');
    expect(res.e1DomainEvidenceEligible).toBe(false);

    // Single-label domains like "com" MUST NOT align with "partner.com"
    expect(domainsAlign('com', 'partner.com')).toBe(false);
    expect(domainsAlign('partner.com', 'com')).toBe(false);
    expect(domainsAlign('mail.partner.com', 'partner.com')).toBe(true);
  });

  it('[R2-P0-4] refuses E1 on intra_tenant self-send or when trustedBoundaryVerified=false', () => {
    const rawClean = [
      'Authentication-Results: mx.trusted-gateway.cn; spf=pass smtp.mailfrom=partner.example; dkim=pass header.d=partner.example; dmarc=pass header.from=partner.example',
      'From: <sales@partner.example>',
    ].join('\r\n');

    // Intra-tenant self-send MUST NOT extrapolate to external MX cleaning
    const intraRes = evaluateInboundAuthResults(rawClean, {
      trustedAuthservIds,
      expectedSenderDomain: 'partner.example',
      testScope: 'intra_tenant',
      trustedBoundaryVerified: true,
    });
    expect(intraRes.verdictKind).toBe('unverified_boundary_or_scope');
    expect(intraRes.e1DomainEvidenceEligible).toBe(false);
    expect(intraRes.maxDisplayLabel).toBe('暂时无法核实发件域');

    // Missing trustedBoundaryVerified proof MUST NOT grant E1
    const noBoundaryRes = evaluateInboundAuthResults(rawClean, {
      trustedAuthservIds,
      expectedSenderDomain: 'partner.example',
      testScope: 'cross_domain_external_mx',
      trustedBoundaryVerified: false,
    });
    expect(noBoundaryRes.verdictKind).toBe('unverified_boundary_or_scope');
    expect(noBoundaryRes.e1DomainEvidenceEligible).toBe(false);
    expect(noBoundaryRes.maxDisplayLabel).toBe('暂时无法核实发件域');
  });

  it('covers all 4 Red-Team Case 3 source sample classes accurately', () => {
    // Class 1: external self-claimed pass only
    const res1 = evaluateInboundAuthResults(
      'From: <sales@partner.example>\r\nAuthentication-Results: forged-probe.invalid; spf=pass; dkim=pass; dmarc=pass',
      {
        trustedAuthservIds,
        expectedSenderDomain: 'partner.example',
        testScope: 'cross_domain_external_mx',
        trustedBoundaryVerified: true,
      },
    );
    expect(res1.e1DomainEvidenceEligible).toBe(false);

    // Class 2: external pass conflicting with trusted fail
    const res2 = evaluateInboundAuthResults(
      [
        'Authentication-Results: mx.trusted-gateway.cn; spf=fail; dkim=fail; dmarc=fail',
        'Authentication-Results: forged-probe.invalid; spf=pass; dkim=pass; dmarc=pass',
        'From: <sales@partner.example>',
      ].join('\r\n'),
      {
        trustedAuthservIds,
        expectedSenderDomain: 'partner.example',
        testScope: 'cross_domain_external_mx',
        trustedBoundaryVerified: true,
      },
    );
    expect(res2.e1DomainEvidenceEligible).toBe(false);

    // Class 3: no trusted result
    const res3 = evaluateInboundAuthResults('From: <sales@partner.example>\r\nSubject: Plain', {
      trustedAuthservIds,
      expectedSenderDomain: 'partner.example',
      testScope: 'cross_domain_external_mx',
      trustedBoundaryVerified: true,
    });
    expect(res3.e1DomainEvidenceEligible).toBe(false);

    // Class 4: cross-domain trusted boundary + aligned pass -> at most "发件域已核验", never representative authority
    const res4 = evaluateInboundAuthResults(
      [
        'Authentication-Results: mx.trusted-gateway.cn; spf=pass smtp.mailfrom=partner.example; dkim=pass header.d=partner.example; dmarc=pass header.from=partner.example',
        'From: <sales@partner.example>',
      ].join('\r\n'),
      {
        trustedAuthservIds,
        expectedSenderDomain: 'partner.example',
        testScope: 'cross_domain_external_mx',
        trustedBoundaryVerified: true,
      },
    );
    expect(res4.verdictKind).toBe('trusted_aligned_pass');
    expect(res4.e1DomainEvidenceEligible).toBe(true);
    expect(res4.maxDisplayLabel).toBe('发件域已核验');
    expect(res4.grantsRepresentativeAuthority).toBe(false);
  });
});
