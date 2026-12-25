export interface RawHeaderEntry {
  index: number;
  name: string;
  lowerName: string;
  value: string;
  rawLine: string;
}

export interface ParsedAuthResultEntry {
  index: number;
  authservId: string;
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
  headerFromDomain: string | null;
  dkimDomain: string | null;
  spfDomain: string | null;
  raw: string;
}

export type InboundAuthVerdictKind =
  | 'trusted_aligned_pass'
  | 'external_only_untrusted'
  | 'trusted_fail_conflict'
  | 'no_trusted_result'
  | 'domain_mismatch'
  | 'unverified_boundary_or_scope';

export interface InboundAuthEvaluation {
  verdictKind: InboundAuthVerdictKind;
  trustedHeaderPresent: boolean;
  topTrustedAuthservId: string | null;
  forgedHeaderDisposition: 'stripped' | 'kept_below_trusted' | 'spoof_risk' | 'unknown';
  spfResult: string | null;
  dkimResult: string | null;
  dmarcResult: string | null;
  domainAligned: 'pass' | 'fail' | 'unverified';
  e1DomainEvidenceEligible: boolean;
  maxDisplayLabel: '发件域已核验' | '暂时无法核实发件域';
  grantsRepresentativeAuthority: false;
  parsedHeaders: ParsedAuthResultEntry[];
  reason: string;
}

/**
 * Order-preserving RFC 5322 header parser.
 * Unfolds folded continuation lines (CRLF + WSP) and keeps EVERY duplicate header
 * in exact physical top-to-bottom appearance order.
 */
export function parseHeadersInOrder(rawMessageOrHeaders: string): RawHeaderEntry[] {
  const splitIdx = rawMessageOrHeaders.search(/\r?\n\r?\n/);
  const headerBlock =
    splitIdx === -1 ? rawMessageOrHeaders : rawMessageOrHeaders.slice(0, splitIdx);

  const physicalLines = headerBlock.split(/\r?\n/);
  const unfolded: string[] = [];

  for (const line of physicalLines) {
    if (line.length === 0) continue;
    if (/^[ \t]/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += ' ' + line.trim();
    } else {
      unfolded.push(line);
    }
  }

  const entries: RawHeaderEntry[] = [];
  for (const line of unfolded) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim();
    const value = line.slice(colonIdx + 1).trim();
    entries.push({
      index: entries.length,
      name,
      lowerName: name.toLowerCase(),
      value,
      rawLine: line,
    });
  }
  return entries;
}

export function getFirstHeaderValue(
  headers: readonly RawHeaderEntry[],
  name: string,
): string | null {
  const lower = name.toLowerCase();
  const found = headers.find((h) => h.lowerName === lower);
  return found ? found.value : null;
}

export function extractDomainFromAddress(addressHeader: string | null): string | null {
  if (!addressHeader) return null;
  const angleMatch = addressHeader.match(/<[^<>@]+@([^<>@\s]+)>/);
  if (angleMatch?.[1]) return angleMatch[1].trim().toLowerCase();
  const bareMatch = addressHeader.match(/[^\s@<>]+@([^\s@<>,;]+)/);
  if (bareMatch?.[1]) return bareMatch[1].trim().toLowerCase();
  return null;
}

function stripRfc5322Comments(input: string): string {
  let current = input;
  let previous = '';
  while (current !== previous) {
    previous = current;
    current = current.replace(/\([^()]*\)/g, ' ');
  }
  return current;
}

function extractAuthMethodResult(clause: string, method: 'spf' | 'dkim' | 'dmarc'): string | null {
  const cleaned = stripRfc5322Comments(clause).trim();
  const re = new RegExp(`(?:^|;)\\s*${method}\\s*=\\s*([a-zA-Z0-9_-]+)`, 'i');
  const match = cleaned.match(re);
  return match?.[1] ? match[1].toLowerCase() : null;
}

function extractPropDomain(clause: string, propName: string): string | null {
  const cleaned = stripRfc5322Comments(clause);
  const re = new RegExp(`${propName}\\s*=\\s*([^;\\s()]+)`, 'i');
  const match = cleaned.match(re);
  if (!match?.[1]) return null;
  const raw = match[1].replace(/^["']|["']$/g, '').trim().toLowerCase();
  if (raw.includes('@')) {
    return raw.split('@')[1] ?? null;
  }
  return raw;
}

/**
 * Parses all Authentication-Results headers in exact top-to-bottom physical order (RFC 8601).
 */
export function parseAuthenticationResultsHeaders(
  headers: readonly RawHeaderEntry[],
): ParsedAuthResultEntry[] {
  const results: ParsedAuthResultEntry[] = [];
  for (const h of headers) {
    if (h.lowerName !== 'authentication-results') continue;
    const semiIdx = h.value.indexOf(';');
    const authservRaw = stripRfc5322Comments(
      (semiIdx === -1 ? h.value : h.value.slice(0, semiIdx)).trim(),
    ).trim();
    const authservId = authservRaw.split(/\s+/)[0]?.toLowerCase() ?? '';
    const rest = semiIdx === -1 ? '' : h.value.slice(semiIdx + 1).trim();

    results.push({
      index: h.index,
      authservId,
      spf: extractAuthMethodResult(rest, 'spf'),
      dkim: extractAuthMethodResult(rest, 'dkim'),
      dmarc: extractAuthMethodResult(rest, 'dmarc'),
      headerFromDomain: extractPropDomain(rest, 'header\\.from'),
      dkimDomain: extractPropDomain(rest, 'header\\.d'),
      spfDomain:
        extractPropDomain(rest, 'smtp\\.mailfrom') ??
        extractPropDomain(rest, 'smtp\\.helo'),
      raw: h.value,
    });
  }
  return results;
}

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export function isValidMultiLabelDomain(domain: string | null | undefined): boolean {
  if (!domain) return false;
  const trimmed = domain.trim().toLowerCase().replace(/\.$/, '');
  const labels = trimmed.split('.');
  if (labels.length < 2) return false;
  return labels.every((lbl) => DOMAIN_LABEL_REGEX.test(lbl));
}

export function domainsAlign(a: string | null, b: string | null): boolean {
  if (!isValidMultiLabelDomain(a) || !isValidMultiLabelDomain(b)) return false;
  const left = a!.trim().toLowerCase().replace(/\.$/, '');
  const right = b!.trim().toLowerCase().replace(/\.$/, '');
  return left === right || left.endsWith(`.${right}`) || right.endsWith(`.${left}`);
}

export interface EvaluateInboundAuthOptions {
  trustedAuthservIds: readonly string[];
  expectedSenderDomain?: string | null;
  forgedAuthservId?: string;
  /**
   * Required trust boundary closure (R2-P0-4):
   * E1 can ONLY be granted when BOTH:
   * - testScope === 'cross_domain_external_mx' (intra-tenant self-send NEVER proves external cleaning)
   * - trustedBoundaryVerified === true (provider inbound MX boundary / authserv-id ownership proven)
   */
  testScope?: 'intra_tenant' | 'cross_domain_external_mx' | 'not_probed';
  trustedBoundaryVerified?: boolean;
}

/**
 * Evaluates inbound Authentication-Results headers under RFC 8601 §5 and Red-Team Case 3:
 * - ANY untrusted Authentication-Results appearing ABOVE the first trusted header => spoof_risk (blocked).
 * - First item after ";" (e.g. `dmarc=fail` or `spf=pass`) and RFC 5322 comments are parsed accurately.
 * - Single-label domains (e.g. `com`) are rejected by domainsAlign().
 * - Intra-tenant self-send or unproven trusted boundary MUST NOT grant E1.
 */
export function evaluateInboundAuthResults(
  rawHeadersOrEntries: string | readonly RawHeaderEntry[],
  options: EvaluateInboundAuthOptions,
): InboundAuthEvaluation {
  const headers =
    typeof rawHeadersOrEntries === 'string'
      ? parseHeadersInOrder(rawHeadersOrEntries)
      : rawHeadersOrEntries;

  const parsed = parseAuthenticationResultsHeaders(headers);
  const trustedSet = new Set(
    options.trustedAuthservIds.map((id) => id.trim().toLowerCase()).filter(Boolean),
  );
  const forgedId = (options.forgedAuthservId ?? 'forged-probe.invalid').toLowerCase();

  const fromHeader = getFirstHeaderValue(headers, 'from');
  const senderDomain =
    options.expectedSenderDomain?.trim().toLowerCase() ??
    extractDomainFromAddress(fromHeader);

  const trustedEntries = parsed.filter((p) => trustedSet.has(p.authservId));
  const topTrusted = trustedEntries[0] ?? null;
  const untrustedEntries = parsed.filter((p) => !trustedSet.has(p.authservId));
  const forgedEntry = parsed.find((p) => p.authservId === forgedId);

  // ANY untrusted header appearing ABOVE the first trusted header is a spoofing risk!
  const anyUntrustedAboveTrusted =
    topTrusted !== null && untrustedEntries.some((u) => u.index < topTrusted.index);

  let forgedHeaderDisposition: InboundAuthEvaluation['forgedHeaderDisposition'] = 'unknown';
  if (anyUntrustedAboveTrusted) {
    forgedHeaderDisposition = 'spoof_risk';
  } else if (!topTrusted && parsed.length > 0) {
    forgedHeaderDisposition = 'spoof_risk';
  } else if (!topTrusted && parsed.length === 0) {
    forgedHeaderDisposition = 'unknown';
  } else if (topTrusted && !forgedEntry && untrustedEntries.length === 0) {
    forgedHeaderDisposition = 'stripped';
  } else if (topTrusted && untrustedEntries.every((u) => u.index > topTrusted.index)) {
    forgedHeaderDisposition = 'kept_below_trusted';
  }

  // Case 3: No trusted header at all
  if (!topTrusted) {
    const hasUntrustedPass = parsed.some(
      (p) => p.spf === 'pass' || p.dkim === 'pass' || p.dmarc === 'pass',
    );
    return {
      verdictKind: hasUntrustedPass ? 'external_only_untrusted' : 'no_trusted_result',
      trustedHeaderPresent: false,
      topTrustedAuthservId: null,
      forgedHeaderDisposition,
      spfResult: null,
      dkimResult: null,
      dmarcResult: null,
      domainAligned: 'unverified',
      e1DomainEvidenceEligible: false,
      maxDisplayLabel: '暂时无法核实发件域',
      grantsRepresentativeAuthority: false,
      parsedHeaders: parsed,
      reason: hasUntrustedPass
        ? '仅存在外部不可信发件方自称通过的 Authentication-Results，严禁显示已核验。'
        : '缺少可信入站网关生成的 Authentication-Results，强制降级 E0。',
    };
  }

  // Any untrusted header above trusted header => spoof risk!
  if (anyUntrustedAboveTrusted) {
    return {
      verdictKind: 'external_only_untrusted',
      trustedHeaderPresent: true,
      topTrustedAuthservId: topTrusted.authservId,
      forgedHeaderDisposition: 'spoof_risk',
      spfResult: topTrusted.spf,
      dkimResult: topTrusted.dkim,
      dmarcResult: topTrusted.dmarc,
      domainAligned: 'fail',
      e1DomainEvidenceEligible: false,
      maxDisplayLabel: '暂时无法核实发件域',
      grantsRepresentativeAuthority: false,
      parsedHeaders: parsed,
      reason: '检测到未知或伪造的不可信 Authentication-Results 出现在首个可信头上方，存在入站清洗缺陷，禁止放行 E1。',
    };
  }

  // Check trusted pass vs explicit fail (including first-item dmarc=fail!)
  const trustedExplicitFail =
    topTrusted.dmarc === 'fail' ||
    (topTrusted.spf === 'fail' && topTrusted.dkim === 'fail') ||
    (topTrusted.spf === 'fail' && topTrusted.dkim !== 'pass') ||
    (topTrusted.dkim === 'fail' && topTrusted.spf !== 'pass');

  const trustedPass =
    !trustedExplicitFail &&
    (topTrusted.dmarc === 'pass' ||
      (topTrusted.spf === 'pass' && topTrusted.dkim === 'pass') ||
      topTrusted.dkim === 'pass' ||
      topTrusted.spf === 'pass');

  if (!trustedPass) {
    return {
      verdictKind: 'trusted_fail_conflict',
      trustedHeaderPresent: true,
      topTrustedAuthservId: topTrusted.authservId,
      forgedHeaderDisposition,
      spfResult: topTrusted.spf,
      dkimResult: topTrusted.dkim,
      dmarcResult: topTrusted.dmarc,
      domainAligned: 'fail',
      e1DomainEvidenceEligible: false,
      maxDisplayLabel: '暂时无法核实发件域',
      grantsRepresentativeAuthority: false,
      parsedHeaders: parsed,
      reason: '可信入站认证头校验失败或与外部自称结果冲突，严禁显示已核验。',
    };
  }

  // Verify alignment with multi-label sender domain
  const alignedViaDmarc =
    topTrusted.dmarc === 'pass' &&
    (topTrusted.headerFromDomain === null
      ? isValidMultiLabelDomain(senderDomain)
      : domainsAlign(topTrusted.headerFromDomain, senderDomain));
  const alignedViaDkim =
    topTrusted.dkim === 'pass' && domainsAlign(topTrusted.dkimDomain, senderDomain);
  const alignedViaSpf =
    topTrusted.spf === 'pass' && domainsAlign(topTrusted.spfDomain, senderDomain);

  const aligned =
    isValidMultiLabelDomain(senderDomain) && (alignedViaDmarc || alignedViaDkim || alignedViaSpf);

  if (!aligned) {
    return {
      verdictKind: 'domain_mismatch',
      trustedHeaderPresent: true,
      topTrustedAuthservId: topTrusted.authservId,
      forgedHeaderDisposition,
      spfResult: topTrusted.spf,
      dkimResult: topTrusted.dkim,
      dmarcResult: topTrusted.dmarc,
      domainAligned: 'fail',
      e1DomainEvidenceEligible: false,
      maxDisplayLabel: '暂时无法核实发件域',
      grantsRepresentativeAuthority: false,
      parsedHeaders: parsed,
      reason: '可信认证头通过但未与有效多标签发件人域名对齐，强制降级为不可核实。',
    };
  }

  // Closure of source trust boundary: intra-tenant or unverified boundary CANNOT grant E1!
  const testScope = options.testScope ?? 'not_probed';
  const trustedBoundaryVerified = options.trustedBoundaryVerified === true;

  if (testScope !== 'cross_domain_external_mx' || !trustedBoundaryVerified) {
    return {
      verdictKind: 'unverified_boundary_or_scope',
      trustedHeaderPresent: true,
      topTrustedAuthservId: topTrusted.authservId,
      forgedHeaderDisposition,
      spfResult: topTrusted.spf,
      dkimResult: topTrusted.dkim,
      dmarcResult: topTrusted.dmarc,
      domainAligned: 'pass',
      e1DomainEvidenceEligible: false,
      maxDisplayLabel: '暂时无法核实发件域',
      grantsRepresentativeAuthority: false,
      parsedHeaders: parsed,
      reason:
        testScope !== 'cross_domain_external_mx'
          ? '当前仅为同域/非跨外网 MX 测试（testScope 非 cross_domain_external_mx），禁止外推外部入站清洗能力，E1 强制降级。'
          : '缺少服务商入站网关可信边界证明（trustedBoundaryVerified=false），仅凭头名与顺序不足以放行 E1。',
    };
  }

  return {
    verdictKind: 'trusted_aligned_pass',
    trustedHeaderPresent: true,
    topTrustedAuthservId: topTrusted.authservId,
    forgedHeaderDisposition,
    spfResult: topTrusted.spf,
    dkimResult: topTrusted.dkim,
    dmarcResult: topTrusted.dmarc,
    domainAligned: 'pass',
    e1DomainEvidenceEligible: true,
    maxDisplayLabel: '发件域已核验',
    grantsRepresentativeAuthority: false,
    parsedHeaders: parsed,
    reason: '跨外网 MX 可信边界与入站认证头通过且与发件域对齐；最多显示“发件域已核验”，绝不赋予代表权。',
  };
}

export interface DsnRecipientStatus {
  finalRecipient: string;
  action: 'failed' | 'delayed' | 'delivered' | 'relayed' | 'expanded' | 'unknown';
  statusCode: string | null;
  diagnosticCode: string | null;
}

export interface ParsedDsnBounce {
  isRfc3464: boolean;
  reportingMta: string | null;
  originalEnvelopeId: string | null;
  recipients: DsnRecipientStatus[];
}

/**
 * Parses RFC 3464 message/delivery-status bounce payloads per recipient.
 */
export function parseDsnBounce(rawMessage: string): ParsedDsnBounce {
  const isRfc3464 = /content-type\s*:\s*message\/delivery-status/i.test(rawMessage);
  if (!isRfc3464) {
    return {
      isRfc3464: false,
      reportingMta: null,
      originalEnvelopeId: null,
      recipients: [],
    };
  }

  const reportingMtaMatch = rawMessage.match(/Reporting-MTA\s*:\s*(?:dns;\s*)?([^\r\n]+)/i);
  const envIdMatch = rawMessage.match(/Original-Envelope-Id\s*:\s*([^\r\n]+)/i);

  const recipientBlocks = rawMessage.split(/(?=Final-Recipient\s*:)/i).slice(1);
  const recipients: DsnRecipientStatus[] = [];

  for (const block of recipientBlocks) {
    const recipientMatch = block.match(/Final-Recipient\s*:\s*(?:rfc822;\s*)?([^\r\n;]+)/i);
    if (!recipientMatch?.[1]) continue;
    const actionMatch = block.match(/Action\s*:\s*([a-zA-Z]+)/i);
    const statusMatch = block.match(/Status\s*:\s*([0-9]+\.[0-9]+\.[0-9]+)/i);
    const diagMatch = block.match(/Diagnostic-Code\s*:\s*([^\r\n]+)/i);

    const rawAction = actionMatch?.[1]?.toLowerCase() ?? 'unknown';
    const action: DsnRecipientStatus['action'] =
      rawAction === 'failed' ||
      rawAction === 'delayed' ||
      rawAction === 'delivered' ||
      rawAction === 'relayed' ||
      rawAction === 'expanded'
        ? rawAction
        : 'unknown';

    recipients.push({
      finalRecipient: recipientMatch[1].trim().toLowerCase(),
      action,
      statusCode: statusMatch?.[1] ?? null,
      diagnosticCode: diagMatch?.[1]?.trim() ?? null,
    });
  }

  return {
    isRfc3464: true,
    reportingMta: reportingMtaMatch?.[1]?.trim() ?? null,
    originalEnvelopeId: envIdMatch?.[1]?.trim() ?? null,
    recipients,
  };
}
