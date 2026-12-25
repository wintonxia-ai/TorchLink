import type { ProbeTargetKind } from '@torchlink/core-sdk/provider-capability';

export const EXIT_POLICY_VIOLATION = 42;
export const DEFAULT_MAX_SEND_COUNT = 5;
export const CONTROLLED_TENANT_HARD_MAX_SEND_COUNT = 5;
export const LOCAL_STANDARD_HARD_MAX_SEND_COUNT = 6;
export const DEFAULT_MIN_SEND_INTERVAL_MS = 3000;
export const DEFAULT_READONLY_MAX_RETRIES = 2;
export const DEFAULT_READONLY_BACKOFFS_MS = [1000, 3000] as const;

export class PolicyViolationError extends Error {
  readonly exitCode = EXIT_POLICY_VIOLATION;
  readonly code:
    | 'EMPTY_WHITELIST'
    | 'WILDCARD_FORBIDDEN'
    | 'RECIPIENT_NOT_ALLOWED'
    | 'SEND_BUDGET_EXCEEDED'
    | 'INVALID_TARGET_OPERATION'
    | 'CONTROLLED_TENANT_REVOKED_REUSE_FORBIDDEN';

  constructor(code: PolicyViolationError['code'], message: string) {
    super(message);
    this.name = 'PolicyViolationError';
    this.code = code;
  }
}

const EMAIL_EXACT_REGEX = /^[^\s@*?,;<>]+@[^\s@*?,;<>]+\.[^\s@*?,;<>]+$/;

/**
 * Parses and validates PROBE_ALLOWED_RECIPIENTS.
 * Strictly forbids empty lists, `*`, domain wildcards (`*@example.com`), or malformed addresses.
 */
export function parseAllowedRecipients(raw: string | undefined): string[] {
  if (!raw || raw.trim().length === 0) {
    throw new PolicyViolationError(
      'EMPTY_WHITELIST',
      'PROBE_ALLOWED_RECIPIENTS is required and cannot be empty.',
    );
  }

  const entries = raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  if (entries.length === 0) {
    throw new PolicyViolationError(
      'EMPTY_WHITELIST',
      'PROBE_ALLOWED_RECIPIENTS must contain at least one explicit test email address.',
    );
  }

  const normalized: string[] = [];
  for (const entry of entries) {
    if (entry.includes('*') || entry.includes('?')) {
      throw new PolicyViolationError(
        'WILDCARD_FORBIDDEN',
        `Wildcard patterns are strictly forbidden in PROBE_ALLOWED_RECIPIENTS: "${entry}"`,
      );
    }
    if (!EMAIL_EXACT_REGEX.test(entry)) {
      throw new PolicyViolationError(
        'RECIPIENT_NOT_ALLOWED',
        `Invalid exact email entry in PROBE_ALLOWED_RECIPIENTS: "${entry}"`,
      );
    }
    normalized.push(entry.toLowerCase());
  }

  return Array.from(new Set(normalized));
}

/**
 * Validates that every target recipient (To, Cc, iMIP ATTENDEE, DSN target) is in the exact whitelist.
 * Throws PolicyViolationError (exit code 42) immediately if any address is not allowed.
 */
export function assertRecipientsAllowed(
  allowedRecipients: readonly string[],
  targetRecipients: readonly string[],
): void {
  if (allowedRecipients.length === 0) {
    throw new PolicyViolationError(
      'EMPTY_WHITELIST',
      'No allowed recipients configured; refusing all outbound send attempts.',
    );
  }

  for (const allowed of allowedRecipients) {
    if (allowed.includes('*') || allowed.includes('?')) {
      throw new PolicyViolationError(
        'WILDCARD_FORBIDDEN',
        `Wildcard recipient whitelist entry is forbidden: "${allowed}"`,
      );
    }
  }

  if (targetRecipients.length === 0) {
    throw new PolicyViolationError(
      'RECIPIENT_NOT_ALLOWED',
      'Target recipient list cannot be empty.',
    );
  }

  const allowedSet = new Set(allowedRecipients.map((a) => a.trim().toLowerCase()));
  for (const rawTarget of targetRecipients) {
    const target = rawTarget.trim().toLowerCase();
    if (!target || target.includes('*') || !allowedSet.has(target)) {
      throw new PolicyViolationError(
        'RECIPIENT_NOT_ALLOWED',
        `Recipient "${rawTarget}" is not in PROBE_ALLOWED_RECIPIENTS whitelist. Aborting with exit code ${EXIT_POLICY_VIOLATION}.`,
      );
    }
  }
}

export function getHardMaxSendCount(targetKind: ProbeTargetKind = 'controlled_tenant'): number {
  return targetKind === 'local_standard'
    ? LOCAL_STANDARD_HARD_MAX_SEND_COUNT
    : CONTROLLED_TENANT_HARD_MAX_SEND_COUNT;
}

export function validateMaxSendCount(
  requestedMax: number,
  targetKind: ProbeTargetKind = 'controlled_tenant',
): number {
  const ceiling = getHardMaxSendCount(targetKind);
  if (!Number.isInteger(requestedMax) || requestedMax < 1 || requestedMax > ceiling) {
    throw new PolicyViolationError(
      'SEND_BUDGET_EXCEEDED',
      `PROBE_MAX_SEND_COUNT=${requestedMax} exceeds non-bypassable ceiling (${ceiling}) for targetKind="${targetKind}". Aborting with exit code ${EXIT_POLICY_VIOLATION}.`,
    );
  }
  return requestedMax;
}

export interface SendBudgetGuardOptions {
  allowedRecipients: string[];
  targetKind?: ProbeTargetKind;
  maxSendCount?: number;
  minIntervalMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

/**
 * Non-bypassable send budget & rate-pacing guardrail for a single probe run.
 * - Exact recipient whitelist enforcement (exit code 42 on violation)
 * - Hard send cap locked <= 5 on controlled_tenant (<= 6 only on local_standard)
 * - Atomic pre-sleep slot reservation + serialized queue to prevent concurrent oversending
 * - Minimum interval between sends >= 3000ms
 */
export class SendBudgetGuard {
  readonly allowedRecipients: readonly string[];
  readonly targetKind: ProbeTargetKind;
  readonly maxSendCount: number;
  readonly minIntervalMs: number;
  private readonly nowFn: () => number;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private reservedCount = 0;
  private lastSendAtMs: number | null = null;
  private queue: Promise<void> = Promise.resolve();
  readonly recordedIntervalsMs: number[] = [];

  constructor(options: SendBudgetGuardOptions) {
    const validated = parseAllowedRecipients(options.allowedRecipients.join(','));
    this.allowedRecipients = validated;
    this.targetKind = options.targetKind ?? 'controlled_tenant';

    const requestedMax = options.maxSendCount ?? DEFAULT_MAX_SEND_COUNT;
    this.maxSendCount = validateMaxSendCount(requestedMax, this.targetKind);

    const requestedMinInterval = options.minIntervalMs ?? DEFAULT_MIN_SEND_INTERVAL_MS;
    if (requestedMinInterval < DEFAULT_MIN_SEND_INTERVAL_MS) {
      throw new PolicyViolationError(
        'INVALID_TARGET_OPERATION',
        `minIntervalMs cannot be less than ${DEFAULT_MIN_SEND_INTERVAL_MS}ms (received ${requestedMinInterval}ms).`,
      );
    }
    this.minIntervalMs = requestedMinInterval;
    this.nowFn = options.now ?? (() => Date.now());
    this.sleepFn =
      options.sleep ??
      ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  get currentSendCount(): number {
    return this.reservedCount;
  }

  get remainingBudget(): number {
    return Math.max(0, this.maxSendCount - this.reservedCount);
  }

  /**
   * Validates recipients, atomically reserves 1 send slot BEFORE sleeping,
   * and serializes spacing so concurrent calls can NEVER oversend or violate minIntervalMs.
   */
  async acquireSendSlot(recipients: readonly string[]): Promise<number> {
    assertRecipientsAllowed(this.allowedRecipients, recipients);

    // Reserve synchronously BEFORE awaiting the pacing queue to defeat concurrent Promise.all oversending
    if (this.reservedCount >= this.maxSendCount) {
      throw new PolicyViolationError(
        'SEND_BUDGET_EXCEEDED',
        `Global send hard cap reached (${this.reservedCount}/${this.maxSendCount}). Aborting to prevent abuse.`,
      );
    }
    this.reservedCount += 1;
    const assignedSlot = this.reservedCount;

    const prev = this.queue;
    let release!: () => void;
    this.queue = new Promise<void>((resolve) => {
      release = resolve;
    });

    await prev;
    try {
      const now = this.nowFn();
      if (this.lastSendAtMs !== null) {
        const elapsed = now - this.lastSendAtMs;
        if (elapsed < this.minIntervalMs) {
          const waitMs = this.minIntervalMs - elapsed;
          await this.sleepFn(waitMs);
          this.recordedIntervalsMs.push(elapsed + waitMs);
        } else {
          this.recordedIntervalsMs.push(elapsed);
        }
      }
      this.lastSendAtMs = this.nowFn();
      return assignedSlot;
    } finally {
      release();
    }
  }
}

/**
 * Strictly enforces 0 retries for write / send operations (aligned with in_flight_unknown).
 */
export async function executeWriteNoRetry<T>(operation: () => Promise<T>): Promise<T> {
  return operation();
}

/**
 * Read-only probe retry helper: maximum 2 retries with 1s -> 3s backoff.
 */
export async function withReadonlyRetry<T>(
  operation: (attempt: number) => Promise<T>,
  options?: {
    maxRetries?: number;
    backoffsMs?: readonly number[];
    sleep?: (ms: number) => Promise<void>;
  },
): Promise<T> {
  const maxRetries = Math.min(
    options?.maxRetries ?? DEFAULT_READONLY_MAX_RETRIES,
    DEFAULT_READONLY_MAX_RETRIES,
  );
  const backoffs = options?.backoffsMs ?? DEFAULT_READONLY_BACKOFFS_MS;
  const sleepFn =
    options?.sleep ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));

  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await operation(attempt);
    } catch (err) {
      if (err instanceof PolicyViolationError) {
        throw err;
      }
      lastError = err;
      if (attempt < maxRetries) {
        const delayMs = backoffs[Math.min(attempt, backoffs.length - 1)] ?? 3000;
        await sleepFn(delayMs);
      }
    }
  }
  throw lastError;
}

const REDACTED = '***REDACTED***';

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Defense-in-depth secret redactor:
 * - Redacts raw secrets, base64(secret), composite base64(user:secret), and base64(\0user\0secret)
 * - Redacts HTTP Authorization / Cookie / Set-Cookie headers
 * - Redacts IMAP LOGIN (including escaped double quotes) and SMTP AUTH PLAIN
 * - Redacts key/value secret parameters
 */
export function redactSecrets(
  input: string,
  secrets: readonly string[] = [],
  usernames: readonly string[] = [],
): string {
  let output = input;

  const candidateTokens = new Set<string>();
  const cleanSecrets = Array.from(
    new Set(
      secrets.filter(
        (s) =>
          typeof s === 'string' &&
          s.trim().length >= 3 &&
          !(s.startsWith('<LOCAL_') && s.endsWith('>')),
      ),
    ),
  );
  const cleanUsers = Array.from(
    new Set(usernames.filter((u) => typeof u === 'string' && u.trim().length > 0)),
  );

  for (const secret of cleanSecrets) {
    candidateTokens.add(secret);
    const b64 = Buffer.from(secret, 'utf8').toString('base64');
    if (b64.length >= 6) candidateTokens.add(b64);

    for (const user of cleanUsers) {
      const basicToken = Buffer.from(`${user}:${secret}`, 'utf8').toString('base64');
      if (basicToken.length >= 6) candidateTokens.add(basicToken);
      const saslPlainToken = Buffer.from(`\u0000${user}\u0000${secret}`, 'utf8').toString(
        'base64',
      );
      if (saslPlainToken.length >= 6) candidateTokens.add(saslPlainToken);
    }
  }

  const orderedTokens = Array.from(candidateTokens).sort((a, b) => b.length - a.length);
  for (const token of orderedTokens) {
    output = output.replace(new RegExp(escapeRegExp(token), 'g'), REDACTED);
  }

  // HTTP Authorization / Cookie / Set-Cookie headers
  output = output.replace(
    /(Authorization\s*:\s*(?:Basic|Bearer|Digest)\s+)[^\r\n"'`]+/gi,
    `$1${REDACTED}`,
  );
  output = output.replace(/(Authorization\s*:\s*)[^\r\n"'`]+/gi, `$1${REDACTED}`);
  output = output.replace(/((?:Set-)?Cookie\s*:\s*)[^\r\n]+/gi, `$1${REDACTED}`);

  // IMAP LOGIN supporting escaped quotes inside quoted strings ("(?:[^"\\]|\\.)*")
  output = output.replace(
    /(\bLOGIN\s+(?:"(?:[^"\\]|\\.)*"|\S+)\s+)(?:"(?:[^"\\]|\\.)*"|\S+)/gi,
    `$1"${REDACTED}"`,
  );
  output = output.replace(/(\bAUTH\s+PLAIN\s+)[A-Za-z0-9+/=]+/gi, `$1${REDACTED}`);

  // Key-value secrets
  output = output.replace(
    /((?:client_secret|access_token|refresh_token|auth_secret|password|secret)\s*[=:]\s*["']?)[^\s&"',;}\]]+/gi,
    `$1${REDACTED}`,
  );

  return output;
}

export function redactObject<T>(
  value: T,
  secrets: readonly string[] = [],
  usernames: readonly string[] = [],
): T {
  if (typeof value === 'string') {
    return redactSecrets(value, secrets, usernames) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item, secrets, usernames)) as T;
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactObject(v, secrets, usernames);
    }
    return out as T;
  }
  return value;
}

export function formatSpikeSubject(runId: string, label: string): string {
  return `[TL-SPIKE:${runId}] ${label}`;
}

export function getSpikeSubjectTag(runId: string): string {
  return `[TL-SPIKE:${runId}]`;
}

export function isSpikeMessageSubject(subject: string | undefined, runId: string): boolean {
  if (!subject) return false;
  return subject.includes(getSpikeSubjectTag(runId));
}
