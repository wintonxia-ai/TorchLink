import type { Readable } from 'node:stream';
import type {
  DirectoryWatermark,
  MailAttachment,
  MailboxSyncHealth,
  PrivateFreeBusyBlock,
  RevocationChannelState,
  RevocationChannelType,
} from '@torchlink/core-sdk';

export type KernelBlobDownloadErrorCode =
  | 'invalid_blob_id'
  | 'identity_mismatch'
  | 'blob_unavailable'
  | 'blob_too_large'
  | 'upstream_error';

export class KernelBlobDownloadError extends Error {
  readonly code: KernelBlobDownloadErrorCode;
  readonly httpStatus: 400 | 403 | 409 | 413 | 502;
  readonly reason: string;

  constructor(
    code: KernelBlobDownloadErrorCode,
    httpStatus: 400 | 403 | 409 | 413 | 502,
    reason: string,
    message: string,
  ) {
    super(message);
    this.name = 'KernelBlobDownloadError';
    this.code = code;
    this.httpStatus = httpStatus;
    this.reason = reason;
  }
}

const SAFE_JMAP_BLOB_ID_RE = /^[A-Za-z0-9._:@~+=-]{1,256}$/;

/**
 * Strictly validates a JMAP blobId before URL template substitution.
 * Rejects path separators, traversal (`..`), query/fragment delimiters, whitespace, and control chars.
 */
export function isValidJmapBlobId(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  if (raw.length === 0 || raw.length > 256) return false;
  if (raw !== raw.trim()) return false;
  if (raw.includes('..') || /[\/\\?#%\s\x00-\x1f\x7f]/.test(raw)) return false;
  return SAFE_JMAP_BLOB_ID_RE.test(raw);
}

export interface KernelDownloadBlobRequest {
  mailboxAddress: string;
  blobId: string;
  name?: string;
  contentType?: string;
  maxBytes: number;
}

export interface KernelDownloadBlobResult {
  stream: Readable;
  contentType: string;
  contentLength?: number;
  abort: () => void;
}

export interface KernelHealthProbe {
  healthy: boolean;
  kernelName: string;
  protocol: 'jmap+caldav+management';
  latencyMs: number;
  detail: string;
}

export interface KernelCalendarPart {
  method: 'REQUEST' | 'CANCEL';
  icsContent: string;
  filename?: string;
}

export interface KernelSubmitEmailRequest {
  gateway?: () => Promise<KernelSubmitEmailResult>;
  actionId: string;
  mailboxAddress: string;
  fromDisplay: string;
  to: string;
  cc?: string[];
  subject: string;
  bodyText: string;
  /** Optional sanitized HTML alternative part for branded templates / Bot mail */
  bodyHtml?: string;
  /** V2.16: Optional RFC 6047 iMIP calendar part for multipart/alternative + application/ics delivery */
  calendarPart?: KernelCalendarPart;
  attachments: MailAttachment[];
  /**
   * Optional raw attachment bytes keyed by attachment.id (or sha256).
   * In StalwartKernelAdapter, if attachments.length > 0 and blob bytes or uploadUrl
   * are missing, submitEmail MUST fail-closed ('rejected') instead of silently dropping attachments.
   */
  attachmentBlobs?: Record<string, Buffer | Uint8Array>;
  rfc822MessageId: string;
  inReplyTo?: string;
  /** V2.21: RFC 5322 References header chain for clean reply threading */
  references?: string[];
}

export interface KernelSubmitCalendarInvitationRequest {
  gateway?: () => Promise<KernelSubmitEmailResult>;
  actionId: string;
  mailboxAddress: string;
  fromDisplay: string;
  to: string;
  toDisplay?: string;
  subject: string;
  bodyText: string;
  bodyHtml: string;
  calendarPart: KernelCalendarPart;
  rfc822MessageId: string;
}

export interface KernelSubmitEmailResult {
  effect_key?: string;
  /**
   * - 'accepted': Kernel explicitly confirmed atomic Email/set + EmailSubmission/set
   * - 'rejected': Kernel explicitly returned notCreated/methodError or fail-closed pre-submit check (guaranteed NOT sent)
   * - 'in_flight_unknown': Network/timeout/ambiguous disconnect after submission started (0 auto-retries)
   */
  outcome: 'accepted' | 'rejected' | 'in_flight_unknown';
  /** Optional structured rejection reason (e.g., sender_identity_not_found for unprovisioned external emails) */
  rejectReason?: 'sender_identity_not_found' | string;
  stalwartSubmissionId?: string;
  rfc822MessageId: string;
  /** V2.21: Uploaded JMAP attachment blobIds keyed by attachment.id (enables Sent re-download) */
  uploadedAttachmentBlobIds?: Record<string, string>;
  detail: string;
}

export interface KernelInboundMessage {
  id: string;
  rfc822MessageId: string;
  fromName: string;
  fromEmail: string;
  /** V2.13 P0-4: Parsed JMAP `from` array length (must be strictly 1 for internal delivery) */
  fromCount?: number;
  /** V2.13 P0-4: Count of raw `From` headers in RFC 5322 message (must be strictly 1) */
  rawFromHeaderCount?: number;
  /** V2.13 P0-4: Parsed JMAP `sender` header email if present */
  senderEmail?: string | null;
  toEmail: string;
  /** V2.21: Full parsed To address list for Reply-All visibility */
  toEmails?: string[];
  /** V2.21: Full parsed Cc address list for Reply-All visibility */
  ccEmails?: string[];
  subject: string;
  bodyText: string;
  sentAtIso: string;
  attachments: MailAttachment[];
  /** V2.16: Extracted text/calendar or application/ics parts (<= 256 KiB each) for METHOD:REPLY RSVP */
  calendarParts?: Array<{ contentType: string; content: string }>;
  /** Raw headers used to verify outermost trusted Authentication-Results */
  rawHeaders: Array<{ name: string; value: string }>;
}

export interface KernelProviderRecheckResult {
  ok: boolean;
  hasNewExternalInboundAfterBaseline: boolean;
  detail: string;
}

export interface KernelProvisionBotResult {
  fresh?: boolean;
  stalwartAccountId: string;
  provisionedMailbox: string;
  /** Credentials stay strictly inside BFF/kernel boundary; never returned to Bot runtime */
  credentialSlotId: string;
}

export interface KernelRevocationChannelReceipt {
  channelType: RevocationChannelType;
  state: RevocationChannelState;
  /** True only when the kernel returned concrete HTTP 2xx proof */
  confirmedByKernel: boolean;
  submittedAt: string | null;
  providerAcceptedAt: string | null;
  providerReceiptAt: string | null;
  detail: string;
}

export interface KernelCalendarPutRequest {
  icalUid: string;
  title: string;
  date: string;
  startTime: string;
  endTime: string;
  timezone: string;
  attendeeEmail?: string;
  description?: string;
  location?: string;
  method: 'REQUEST' | 'CANCEL' | 'REPLY';
  partstat?: 'NEEDS-ACTION' | 'ACCEPTED' | 'DECLINED' | 'TENTATIVE' | 'CANCELLED';
}

export interface KernelCalendarPutResult {
  synced: boolean;
  icalUid: string;
  /** RFC 4791 §4.1 compliant CalDAV VCALENDAR payload (strictly NO METHOD property) */
  caldavIcs?: string;
  /** RFC 6047 iMIP notification VCALENDAR payload (carries METHOD:REQUEST|CANCEL|REPLY) */
  imipIcs?: string;
}

export interface RawCalendarEventCandidate {
  id?: string;
  date: string;
  startTime: string;
  endTime: string;
  timezone: string;
  busyStatus?: 'BUSY' | 'TENTATIVE' | 'OOO';
  source: 'freebusy_only' | 'stripped_on_ingest';
  /** Potentially sensitive fields from fallback VEVENT responses that MUST be stripped */
  summary?: string;
  title?: string;
  location?: string;
  description?: string;
  attendees?: string[];
}

export interface ParsedInboundAuthResult {
  trustedAuthservId: string;
  spf: 'pass' | 'fail' | 'none';
  dkim: 'pass' | 'fail' | 'none';
  dmarc: 'pass' | 'fail' | 'none';
  forgedHeaderStripped: boolean;
  e1Eligible: boolean;
  summary: string;
}

/**
 * Pluggable Self-Hosted Mail & Calendar Kernel Adapter.
 * Decouples TorchLink BFF business logic from Stalwart so an alternative
 * zero-AGPL stack (Postfix + Dovecot + Rspamd + SabreDAV) can be swapped in
 * without rewriting BFF approval, CAS, or frontend contracts.
 */
export interface SelfHostedMailKernelAdapter {
  readonly kernelId: string;
  readonly trustedAuthservId: string;

  probeHealth(): Promise<KernelHealthProbe>;
  getMailboxSyncHealth(mailboxId: string, mailboxAddress: string): Promise<MailboxSyncHealth>;

  /** Fail-closed JMAP pre-send recheck against latest mailbox state */
  providerRecheck(mailboxAddress: string, sinceIso?: string): Promise<KernelProviderRecheckResult>;

  /** Atomic JMAP Email/set + EmailSubmission/set with deterministic Message-ID (0 auto-retries) */
  submitEmail(request: KernelSubmitEmailRequest): Promise<KernelSubmitEmailResult>;

  /** V2.16: RFC 6047 iMIP MIME (multipart/alternative text/calendar + application/ics) delivery */
  submitCalendarInvitationEmail(
    request: KernelSubmitCalendarInvitationRequest,
  ): Promise<KernelSubmitEmailResult>;

  /** Query Sent folder by deterministic Message-ID for manual reconciliation */
  hasMessageInSent(mailboxAddress: string, rfc822MessageId: string): Promise<boolean>;

  /** Drain or inspect newly arrived inbound messages stored in kernel mailbox */
  listInboundMessages(
    mailboxAddress: string,
    options?: { limit?: number },
  ): Promise<KernelInboundMessage[]>;

  /** V2.15: Authorized streaming blob download via RFC 8620 downloadUrl with strict identity & byte limit */
  downloadBlob(request: KernelDownloadBlobRequest): Promise<KernelDownloadBlobResult>;

  /** CalDAV RFC 4791 free-busy-query (or stripped VEVENT fallback) returning strict PrivateFreeBusyBlock[] */
  queryPrivateFreeBusy(
    principalId: string,
    weekStart: string,
    weekEnd: string,
  ): Promise<PrivateFreeBusyBlock[]>;

  /** CalDAV PUT (RFC 4791 §4.1 without METHOD) + RFC 6047 iMIP payload (with METHOD) */
  putCalendarEventAndImip(request: KernelCalendarPutRequest): Promise<KernelCalendarPutResult>;

  /** Management API: provision Bot principal & scoped App Password (never returned to Bot runtime) */
  provisionBotAccount(params: {
    botId: string;
    internalAgentId: string;
    legalEntityId: string;
    mailboxAddress: string;
    /** Optional high-entropy internal secret provisioned into mail kernel only; NEVER returned or logged */
    internalSecret?: string;
  }): Promise<KernelProvisionBotResult>;

  /**
   * Management API: parallel multi-channel revocation on Bot stop.
   * Explicitly revokes App Passwords AND OAuth Grants separately and honestly reports
   * any unverified channel as pending_verification / unknown.
   */
  revokeBotCredentialsParallel(params: {
    botId: string;
    stalwartAccountId: string;
    mailboxAddress: string;
    authorizationEndedAt: string;
    internalBlockedAt: string;
  }): Promise<KernelRevocationChannelReceipt[]>;

  /** Optional helper to verify directory watermarks directly */
  getDirectoryWatermarks(mailboxAddress: string): Promise<DirectoryWatermark[]>;
}
