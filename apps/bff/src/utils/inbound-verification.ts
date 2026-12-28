import type { MailSecuritySnapshot } from '@torchlink/core-sdk';
import {
  isTechnicalIdentifierName,
  normalizeValidMailboxEmail,
  sanitizeHumanDisplayName,
  sanitizeSenderDisplayName,
} from '../auth/host-assertion';
import { parseTrustedInboundAuthResults } from '../kernel/private-calendar-sanitizer';
import type { KernelInboundMessage, ParsedInboundAuthResult } from '../kernel/types';
import type { BffStore, BotEntity, IsolationScope, PrincipalRecord } from '../store/types';

const AUTH_FAIL_OR_NONE_TOKEN_RE =
  /\b(?:spf|dkim|dmarc|arc|auth)=(?:fail|softfail|hardfail|permerror|temperror|none)\b/i;
const AUTH_EXPLICIT_FAIL_RE =
  /\b(?:spf|dkim|dmarc|arc|auth)=(?:fail|softfail|hardfail|permerror|temperror)\b/i;
const RECEIVED_SPF_FAIL_RE = /^\s*(?:fail|softfail|permerror|temperror)\b/i;
const ALLOWED_LOCAL_RECEIVED_PROTOCOLS = new Set([
  'jmap',
  'lmtp',
  'local',
  'esmtpa',
  'esmtpsa',
  'smtpa',
  'smtpsa',
  'utf8smtpa',
  'utf8smtpsa',
]);
const RFC2047_ENCODED_WORD_AT_START_RE =
  /^=\?[A-Za-z0-9._-]+\?[QqBb]\?[^\s?<>",;:]+\?=/;

/**
 * V2.14 Strict Fail-Closed RFC 5322 Single-Mailbox `addr-spec` Extractor (for `From` / `Sender`).
 * Shared across human inbound sync (`mail.ts`) and Bot Gateway inbound sync (`bot-gateway.ts`).
 */
export function extractStrictSingleRfc5322Email(rawValue: string): string | null {
  if (typeof rawValue !== 'string') return null;

  // Reject ASCII control characters and bare CR/LF not followed by folding whitespace (SP/HTAB)
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(rawValue)) return null;
  if (/\r(?!\n[ \t])/.test(rawValue)) return null;
  if (/\n(?![ \t])/.test(rawValue)) return null;

  // Unfold valid RFC 5322 header folding whitespace
  const input = rawValue.replace(/\r?\n[ \t]+/g, ' ').trim();
  if (!input) return null;

  const len = input.length;
  let i = 0;
  let angleEmail: string | null = null;
  let sawQuotedDisplay = false;
  let sawEncodedWord = false;
  const bareTokensBeforeAngle: string[] = [];

  while (i < len) {
    const ch = input[i]!;

    // 1. Linear whitespace
    if (ch === ' ' || ch === '\t') {
      i += 1;
      continue;
    }

    // 2. Parenthesized comment `(...)` (supports nested comments & quoted-pair escapes)
    if (ch === '(') {
      let depth = 1;
      i += 1;
      while (i < len && depth > 0) {
        const c = input[i]!;
        if (c === '\\') {
          if (i + 1 >= len) return null;
          i += 2;
          continue;
        }
        if (c === '(') {
          depth += 1;
        } else if (c === ')') {
          depth -= 1;
        }
        i += 1;
      }
      if (depth !== 0) return null;
      continue;
    }

    if (ch === ')') return null;

    if (angleEmail !== null) {
      return null;
    }

    if (ch === ',' || ch === ':' || ch === ';') {
      return null;
    }

    if (ch === '>') return null;

    if (ch === '"') {
      i += 1;
      let closed = false;
      while (i < len) {
        const c = input[i]!;
        if (c === '\\') {
          if (i + 1 >= len) return null;
          i += 2;
          continue;
        }
        if (c === '"') {
          closed = true;
          i += 1;
          break;
        }
        i += 1;
      }
      if (!closed) return null;
      sawQuotedDisplay = true;
      continue;
    }

    if (ch === '<') {
      const start = i + 1;
      let end = -1;
      let j = start;
      while (j < len) {
        const c = input[j]!;
        if (c === '>') {
          end = j;
          break;
        }
        if (
          c === '<' ||
          c === '"' ||
          c === '(' ||
          c === ')' ||
          c === ',' ||
          c === ':' ||
          c === ';' ||
          c === '\\'
        ) {
          return null;
        }
        j += 1;
      }
      if (end === -1) return null;
      const inner = input.slice(start, end).trim();
      if (!inner || /\s/.test(inner)) return null;
      const valid = normalizeValidMailboxEmail(inner);
      if (!valid) return null;
      angleEmail = valid;
      i = end + 1;
      continue;
    }

    if (ch === '=' && i + 1 < len && input[i + 1] === '?') {
      const rest = input.slice(i);
      const match = rest.match(RFC2047_ENCODED_WORD_AT_START_RE);
      if (match) {
        const afterIdx = i + match[0].length;
        const nextCh = afterIdx < len ? input[afterIdx] : '';
        if (
          !nextCh ||
          nextCh === ' ' ||
          nextCh === '\t' ||
          nextCh === '<' ||
          nextCh === '(' ||
          nextCh === '"'
        ) {
          sawEncodedWord = true;
          i = afterIdx;
          continue;
        }
        return null;
      }
    }

    const tokenStart = i;
    while (i < len) {
      const c = input[i]!;
      if (
        c === ' ' ||
        c === '\t' ||
        c === '<' ||
        c === '>' ||
        c === '(' ||
        c === ')' ||
        c === '"' ||
        c === ',' ||
        c === ':' ||
        c === ';'
      ) {
        break;
      }
      i += 1;
    }
    const token = input.slice(tokenStart, i);
    if (!token) return null;
    bareTokensBeforeAngle.push(token);
  }

  if (angleEmail !== null) {
    for (const tok of bareTokensBeforeAngle) {
      if (tok.includes('@')) {
        return null;
      }
    }
    return angleEmail;
  }

  if (sawQuotedDisplay || sawEncodedWord || bareTokensBeforeAngle.length !== 1) {
    return null;
  }
  return normalizeValidMailboxEmail(bareTokensBeforeAngle[0]!);
}

function extractStrictSingleReturnPathEmail(rawValue: string): string | null {
  if (typeof rawValue !== 'string') return null;
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(rawValue)) return null;
  if (/\r(?!\n[ \t])/.test(rawValue)) return null;
  if (/\n(?![ \t])/.test(rawValue)) return null;

  const trimmed = rawValue.replace(/\r?\n[ \t]+/g, ' ').trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('<')) {
    if (!trimmed.endsWith('>')) return null;
    const inner = trimmed.slice(1, -1).trim();
    if (!inner || /[<>]/.test(inner) || /\s/.test(inner)) return null;
    return normalizeValidMailboxEmail(inner);
  }
  if (/[<>]/.test(trimmed)) return null;
  return normalizeValidMailboxEmail(trimmed);
}

function isLoopbackIpLiteral(rawIp: string): boolean {
  const cleaned = rawIp.trim().replace(/^ipv6:/i, '').toLowerCase();
  return cleaned === '127.0.0.1' || cleaned === '::1' || cleaned === '0:0:0:0:0:0:0:1';
}

function validateStructuredReceivedHeaders(
  receivedHeaders: string[],
  trustedAuthservId: string,
): { ok: boolean; hopCount: number } {
  if (receivedHeaders.length === 0) {
    return { ok: true, hopCount: 0 };
  }
  if (receivedHeaders.length > 1) {
    return { ok: false, hopCount: receivedHeaders.length };
  }

  const trustedHost = trustedAuthservId.trim().toLowerCase().replace(/\.$/, '');
  const unfolded = receivedHeaders[0]!.replace(/\s+/g, ' ').trim();

  const byMatch = unfolded.match(/\bby\s+([^\s;(]+)/i);
  const byHost = byMatch?.[1]?.trim().toLowerCase().replace(/\.$/, '') ?? '';
  if (!byHost || !trustedHost || byHost !== trustedHost) {
    return { ok: false, hopCount: 1 };
  }

  const withMatch = unfolded.match(/\bwith\s+([a-z0-9_-]+)/i);
  const protocol = withMatch?.[1]?.trim().toLowerCase() ?? '';
  if (!protocol || !ALLOWED_LOCAL_RECEIVED_PROTOCOLS.has(protocol)) {
    return { ok: false, hopCount: 1 };
  }

  const bracketMatches = [...unfolded.matchAll(/\[([^\]]+)\]/g)];
  let sawLoopbackIp = false;
  for (const bm of bracketMatches) {
    const token = bm[1]?.trim() ?? '';
    if (!token) return { ok: false, hopCount: 1 };
    if (!isLoopbackIpLiteral(token)) {
      return { ok: false, hopCount: 1 };
    }
    sawLoopbackIp = true;
  }

  const parenMatches = [...unfolded.matchAll(/\(([^)]*)\)/g)];
  for (const pm of parenMatches) {
    const inner = pm[1] ?? '';
    const bareIpv4s = inner.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
    for (const ip of bareIpv4s) {
      if (!isLoopbackIpLiteral(ip)) {
        return { ok: false, hopCount: 1 };
      }
      sawLoopbackIp = true;
    }
  }

  const isPureLocalProtocol = protocol === 'jmap' || protocol === 'lmtp' || protocol === 'local';
  if (!isPureLocalProtocol && !sawLoopbackIp) {
    return { ok: false, hopCount: 1 };
  }

  return { ok: true, hopCount: 1 };
}

export interface LocalInternalDeliveryCheckMeta {
  fromCount?: number;
  rawFromHeaderCount?: number;
  senderEmail?: string | null;
  hasVerifiedOutboundProvenance?: boolean;
}

/**
 * V2.13 + V2.14 + V2.21 Strict Fail-Closed Gate for Same-Enterprise Internal Mail.
 * Single shared source of truth used by BOTH `mail.ts` and `bot-gateway.ts`.
 */
export function isAuthenticLocalInternalDelivery(
  rawHeaders: Array<{ name: string; value: string }>,
  fromEmail: string,
  authResult: ParsedInboundAuthResult,
  trustedAuthservId: string,
  meta?: LocalInternalDeliveryCheckMeta,
): boolean {
  const normalizedFrom = normalizeValidMailboxEmail(fromEmail);
  if (!normalizedFrom) return false;

  if (meta?.fromCount !== undefined && meta.fromCount !== 1) {
    return false;
  }
  if (meta?.rawFromHeaderCount !== undefined && meta.rawFromHeaderCount !== 1) {
    return false;
  }
  if (meta?.senderEmail) {
    const normalizedSenderField = normalizeValidMailboxEmail(meta.senderEmail);
    if (!normalizedSenderField || normalizedSenderField !== normalizedFrom) {
      return false;
    }
  }

  if (
    authResult.spf === 'fail' ||
    authResult.dkim === 'fail' ||
    authResult.dmarc === 'fail' ||
    authResult.forgedHeaderStripped
  ) {
    return false;
  }

  const trustedLower = trustedAuthservId.trim().toLowerCase().replace(/\.$/, '');
  const receivedHeaders: string[] = [];
  const authResultsHeaders: Array<{ index: number; value: string }> = [];
  const fromHeaders: string[] = [];
  const returnPathHeaders: string[] = [];
  const senderHeaders: string[] = [];
  let firstReceivedIndex = Number.POSITIVE_INFINITY;

  for (let idx = 0; idx < rawHeaders.length; idx += 1) {
    const h = rawHeaders[idx]!;
    const headerName = h.name.trim().toLowerCase();
    const headerVal = h.value.trim();

    if (headerName.startsWith('x-resend') || headerName.startsWith('svix-')) {
      return false;
    }

    if (headerName === 'from') {
      fromHeaders.push(headerVal);
    } else if (headerName === 'return-path') {
      returnPathHeaders.push(headerVal);
    } else if (headerName === 'sender') {
      senderHeaders.push(headerVal);
    } else if (headerName === 'received') {
      receivedHeaders.push(headerVal);
      if (idx < firstReceivedIndex) {
        firstReceivedIndex = idx;
      }
    } else if (headerName === 'authentication-results') {
      authResultsHeaders.push({ index: idx, value: headerVal });
    } else if (headerName === 'arc-authentication-results') {
      if (AUTH_EXPLICIT_FAIL_RE.test(headerVal)) {
        return false;
      }
    } else if (headerName === 'received-spf') {
      if (RECEIVED_SPF_FAIL_RE.test(headerVal)) {
        return false;
      }
    }
  }

  if (fromHeaders.length > 1) {
    return false;
  }
  if (fromHeaders.length === 1) {
    const parsedFromEmail = extractStrictSingleRfc5322Email(fromHeaders[0]!);
    if (!parsedFromEmail || parsedFromEmail !== normalizedFrom) {
      return false;
    }
  }

  if (returnPathHeaders.length > 1) {
    return false;
  }
  if (returnPathHeaders.length === 1) {
    const rpEmail = extractStrictSingleReturnPathEmail(returnPathHeaders[0]!);
    if (!rpEmail || rpEmail !== normalizedFrom) {
      return false;
    }
  }

  if (senderHeaders.length > 1) {
    return false;
  }
  if (senderHeaders.length === 1) {
    const parsedSenderEmail = extractStrictSingleRfc5322Email(senderHeaders[0]!);
    if (!parsedSenderEmail || parsedSenderEmail !== normalizedFrom) {
      return false;
    }
  }

  const receivedCheck = validateStructuredReceivedHeaders(receivedHeaders, trustedAuthservId);
  if (!receivedCheck.ok) {
    return false;
  }

  if (authResultsHeaders.length > 1) {
    return false;
  }

  if (authResultsHeaders.length === 1) {
    const ar = authResultsHeaders[0]!;
    if (ar.index > firstReceivedIndex) {
      return false;
    }
    const firstToken = ar.value.split(/[\s;]/)[0]?.trim().toLowerCase().replace(/\.$/, '') ?? '';
    if (!firstToken || firstToken !== trustedLower) {
      return false;
    }
    if (AUTH_FAIL_OR_NONE_TOKEN_RE.test(ar.value)) {
      return false;
    }
    if (/\bauth=pass\b/i.test(ar.value)) {
      return true;
    }
    return false;
  }

  if (receivedCheck.hopCount === 0 && meta?.hasVerifiedOutboundProvenance === true) {
    return true;
  }

  return false;
}

export type ActiveInternalSender =
  | { kind: 'principal'; principal: PrincipalRecord }
  | { kind: 'bot'; bot: BotEntity };

export interface EvaluatedInboundVerification {
  normalizedFromEmail: string;
  authResult: ParsedInboundAuthResult;
  candidateInternalSender: ActiveInternalSender | null;
  internalSender: ActiveInternalSender | null;
  isSameEnterpriseInternal: boolean;
  resolvedFromName: string;
  verificationLevel: 'E0' | 'E1' | 'E2';
  verifyLabel: string;
  threadLabels: Array<{ id: string; name: string; color: string }>;
  securityDetails: MailSecuritySnapshot;
}

/**
 * Shared fail-closed inbound sender verification & classification pipeline used by BOTH
 * human mailbox sync (`mail.ts`) and Bot Gateway inbound sync (`bot-gateway.ts`).
 */
export async function evaluateInboundMessageVerification(params: {
  store: BffStore;
  scope: IsolationScope;
  recipientMailbox: string;
  trustedAuthservId: string;
  msg: KernelInboundMessage;
  externalCurrentStatus: string;
}): Promise<EvaluatedInboundVerification> {
  const { store, scope, recipientMailbox, trustedAuthservId, msg, externalCurrentStatus } = params;
  const normalizedFromEmail = msg.fromEmail.trim().toLowerCase();
  const authResult = parseTrustedInboundAuthResults(msg.rawHeaders, trustedAuthservId);

  const candidateInternalSender = await store.findActiveInternalSenderByEmailInLegalEntity(
    scope.tenantId,
    scope.legalEntityId,
    normalizedFromEmail,
  );

  const hasVerifiedOutboundProvenance =
    candidateInternalSender !== null && Boolean(msg.rfc822MessageId?.trim())
      ? await store.hasVerifiedInternalOutboundProvenance(
          { tenantId: scope.tenantId, legalEntityId: scope.legalEntityId },
          {
            messageId: msg.rfc822MessageId,
            senderEmail: normalizedFromEmail,
            recipientEmail: recipientMailbox,
          },
        )
      : false;

  const internalSender =
    candidateInternalSender !== null &&
    isAuthenticLocalInternalDelivery(
      msg.rawHeaders,
      normalizedFromEmail,
      authResult,
      trustedAuthservId,
      {
        fromCount: msg.fromCount,
        rawFromHeaderCount: msg.rawFromHeaderCount,
        senderEmail: msg.senderEmail,
        hasVerifiedOutboundProvenance,
      },
    )
      ? candidateInternalSender
      : null;

  const isSameEnterpriseInternal = internalSender !== null;

  const rawHeaderNameClean =
    msg.fromName &&
    msg.fromName.trim().toLowerCase() !== normalizedFromEmail &&
    !isTechnicalIdentifierName(msg.fromName)
      ? sanitizeSenderDisplayName(msg.fromName, normalizedFromEmail)
      : null;
  const directoryRealName =
    internalSender?.kind === 'principal'
      ? sanitizeHumanDisplayName(internalSender.principal.name, internalSender.principal.userId)
      : internalSender?.kind === 'bot'
        ? sanitizeSenderDisplayName(internalSender.bot.record.name, normalizedFromEmail)
        : null;
  const resolvedFromName =
    rawHeaderNameClean ||
    directoryRealName ||
    sanitizeSenderDisplayName(msg.fromName, normalizedFromEmail);

  const verificationLevel: 'E0' | 'E1' | 'E2' = isSameEnterpriseInternal
    ? 'E2'
    : authResult.e1Eligible
      ? 'E1'
      : 'E0';
  const verifyLabel = isSameEnterpriseInternal
    ? internalSender.kind === 'bot'
      ? '本企业内部 Bot'
      : '本企业成员'
    : authResult.e1Eligible
      ? '域认证通过 · 代表权未核实'
      : '普通邮箱（未核验）';
  const threadLabels = isSameEnterpriseInternal
    ? [{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }]
    : [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }];

  const securityDetails: MailSecuritySnapshot = isSameEnterpriseInternal
    ? {
        atSendTime: `收信时：本企业同法人内部直投（已核验发件人 ${normalizedFromEmail} 属于同租户活跃${
          internalSender.kind === 'bot' ? '内部 Bot' : '成员'
        }，无认证失败或外部伪造标记）。`,
        currentStatus: '当前：由自建 Stalwart 本地邮局直投落盘，经 BFF 同企业同法人身份核验入控。',
        coverageGap:
          '覆盖缺口：仅确认发件邮箱归属于本企业同法人主体；如涉及对外承诺或合同审批仍须按内部流程复核。',
        inboundDomainCheck: {
          level: 'E2' as const,
          spf: authResult.spf,
          dkim: authResult.dkim,
          dmarc: authResult.dmarc,
          summary: `本企业同法人内部往来（已核验 ${normalizedFromEmail} 属于当前企业同法人活跃${
            internalSender.kind === 'bot' ? '内部 Bot' : '成员'
          }，本地直投且无认证失败标记；原始域检 SPF=${authResult.spf}、DKIM=${authResult.dkim}、DMARC=${authResult.dmarc}）。`,
        },
      }
    : {
        atSendTime: `收信时：${authResult.summary}`,
        currentStatus: externalCurrentStatus,
        coverageGap: '覆盖缺口：对方内部转发、电话及微信沟通未收录。',
        inboundDomainCheck: {
          level: verificationLevel,
          spf: authResult.spf,
          dkim: authResult.dkim,
          dmarc: authResult.dmarc,
          summary: authResult.summary,
        },
      };

  return {
    normalizedFromEmail,
    authResult,
    candidateInternalSender,
    internalSender,
    isSameEnterpriseInternal,
    resolvedFromName,
    verificationLevel,
    verifyLabel,
    threadLabels,
    securityDetails,
  };
}
