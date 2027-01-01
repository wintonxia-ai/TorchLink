import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { BffStore, IsolationScope } from '../store/types';

export const MAX_IDEMPOTENCY_KEY_LENGTH = 128;
/** V2.15 P1-2: Default lease timeout for in-progress (`status_code = 0`) idempotency reservations (120s) */
export const DEFAULT_IDEMPOTENCY_IN_PROGRESS_TTL_MS = 120_000;

/**
 * Visible printable ASCII only (0x21..0x7E): forbids whitespace, CR/LF, control characters, and non-ASCII.
 */
const SAFE_VISIBLE_ASCII_RE = /^[\x21-\x7e]+$/;
const FORBIDDEN_RAW_CONTROL_RE = /[\r\n\x00-\x1f\x7f]/;

export type ParsedIdempotencyKeyResult =
  | { ok: true; key: string | null }
  | {
      ok: false;
      status: 400;
      code: 'HTTP_ERROR';
      reason: 'invalid_idempotency_key';
      message: string;
    };

/**
 * Validates the optional `Idempotency-Key` HTTP header:
 * - Missing header -> `{ ok: true, key: null }`
 * - Present header -> must be a single string, zero CR/LF/control chars, trimmed length 1..128,
 *   and strictly visible ASCII (`0x21..0x7E`, zero whitespace). Otherwise fails closed with 400.
 */
export function validateIdempotencyKeyValue(raw: unknown): ParsedIdempotencyKeyResult {
  if (raw === undefined || raw === null) {
    return { ok: true, key: null };
  }
  if (typeof raw !== 'string') {
    return {
      ok: false,
      status: 400,
      code: 'HTTP_ERROR',
      reason: 'invalid_idempotency_key',
      message: 'Idempotency-Key 格式无效（仅允许单个字符串值）',
    };
  }
  if (FORBIDDEN_RAW_CONTROL_RE.test(raw)) {
    return {
      ok: false,
      status: 400,
      code: 'HTTP_ERROR',
      reason: 'invalid_idempotency_key',
      message: 'Idempotency-Key 包含非法控制字符或换行符',
    };
  }
  const trimmed = raw.trim();
  if (
    trimmed.startsWith('ogw:') ||
    trimmed.length === 0 ||
    trimmed.length > MAX_IDEMPOTENCY_KEY_LENGTH ||
    !SAFE_VISIBLE_ASCII_RE.test(trimmed)
  ) {
    return {
      ok: false,
      status: 400,
      code: 'HTTP_ERROR',
      reason: 'invalid_idempotency_key',
      message: `Idempotency-Key 必须为 1–${MAX_IDEMPOTENCY_KEY_LENGTH} 位安全可见 ASCII 字符且不含空白字符`,
    };
  }
  return { ok: true, key: trimmed };
}

export function parseIdempotencyKeyHeader(request: FastifyRequest): ParsedIdempotencyKeyResult {
  return validateIdempotencyKeyValue(request.headers['idempotency-key']);
}

export function canonicalizeForHash(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalizeForHash);
  }
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    const v = obj[key];
    if (v !== undefined) {
      sorted[key] = canonicalizeForHash(v);
    }
  }
  return sorted;
}

/**
 * Computes a deterministic SHA-256 request hash over the canonical routeKey + recursively key-sorted body.
 */
export function computeCanonicalRequestHash(routeKey: string, body: unknown): string {
  const normalizedBody = body === undefined || body === null ? {} : canonicalizeForHash(body);
  const canonicalEnvelope = JSON.stringify({
    routeKey,
    body: normalizedBody,
  });
  return crypto.createHash('sha256').update(canonicalEnvelope, 'utf8').digest('hex');
}

export interface IdempotencyClaim {
  readonly key: string;
  readonly routeKey: string;
  readonly requestHash: string;
  complete(statusCode: number, responseJson: unknown): Promise<void>;
  release(): Promise<void>;
}

export type AcquireIdempotencySlotResult =
  | { handled: true; claim: null }
  | { handled: false; claim: IdempotencyClaim | null };

/**
 * Atomically reserves an `Idempotency-Key` slot (status_code = 0) before executing business logic:
 * - Invalid header -> sends 400 (`invalid_idempotency_key`)
 * - Replay of completed matching (routeKey, requestHash) -> replays cached status & JSON body
 * - Conflict on routeKey or requestHash -> sends 409 (`409_CONFLICT`, `idempotency_key_conflict`)
 * - Active concurrent in-progress request (statusCode === 0 within lease TTL) -> sends 409 (`409_CONFLICT`, `idempotency_in_progress`)
 * - Expired/crashed in-progress placeholder (statusCode === 0 older than `inProgressTtlMs`) ->
 *   optionally runs `beforeStaleTakeover` (e.g. outbox replay guard for `/send`), then atomically
 *   reclaims the lease via conditional UPDATE (`status_code = 0 AND created_at < NOW() - ttl`)!
 * - Winner receives an `IdempotencyClaim`; callers MUST call `claim.complete(...)` on cacheable success
 *   and `await claim.release()` in a `finally` block so failures/non-cacheable results release the slot safely.
 */
export async function acquireIdempotencySlot(options: {
  store: BffStore;
  scope: IsolationScope;
  request: FastifyRequest;
  reply: FastifyReply;
  routeKey: string;
  body: unknown;
  /** Optional explicit validated key (e.g., when combined with body.idempotency_key) */
  explicitKey?: string | null;
  /** Optional lease timeout for stale status_code=0 placeholder recovery (default 120_000ms) */
  inProgressTtlMs?: number;
  /** Optional injectable timestamp for deterministic lease-expiry unit testing */
  nowMs?: number;
  /**
   * Optional pre-takeover guard invoked BEFORE reclaiming a stale status_code=0 lock
   * (e.g., `/mail/actions/:actionId/send` checks `mail_send_outbox` or `/calendar/invitations/confirm`
   * checks `calendar_invitations` so an already-submitted request replays instead of re-sending,
   * and an actively-sending `'preview'` row keeps the placeholder and returns 409 `idempotency_in_progress`!).
   */
  beforeStaleTakeover?: () => Promise<
    { statusCode: number; body: unknown } | { inProgress: true } | null
  >;
}): Promise<AcquireIdempotencySlotResult> {
  const { store, scope, request, reply, routeKey, body } = options;
  const inProgressTtlMs = options.inProgressTtlMs ?? DEFAULT_IDEMPOTENCY_IN_PROGRESS_TTL_MS;

  let key: string | null;
  if (options.explicitKey !== undefined) {
    key = options.explicitKey;
  } else {
    const parsed = parseIdempotencyKeyHeader(request);
    if (!parsed.ok) {
      reply.code(parsed.status).send({
        code: parsed.code,
        reason: parsed.reason,
        message: parsed.message,
      });
      return { handled: true, claim: null };
    }
    key = parsed.key;
  }

  if (!key) {
    return { handled: false, claim: null };
  }

  const requestHash = computeCanonicalRequestHash(routeKey, body);
  const makeClaim = (): IdempotencyClaim => {
    let settled = false;
    return {
      key,
      routeKey,
      requestHash,
      async complete(statusCode: number, responseJson: unknown): Promise<void> {
        if (settled) return;
        settled = true;
        await store.completeInternalIdempotencyKey({
          scope,
          idempotencyKey: key,
          routeKey,
          requestHash,
          statusCode,
          responseJson,
        });
      },
      async release(): Promise<void> {
        if (settled) return;
        settled = true;
        await store.releaseInternalIdempotencyKey({
          scope,
          idempotencyKey: key,
          routeKey,
          requestHash,
        });
      },
    };
  };

  const handleExistingRecord = (existing: {
    routeKey: string;
    requestHash: string;
    statusCode: number;
    responseJson: unknown;
  }): AcquireIdempotencySlotResult => {
    if (existing.routeKey !== routeKey || existing.requestHash !== requestHash) {
      reply.code(409).send({
        code: '409_CONFLICT',
        reason: 'idempotency_key_conflict',
        message: 'Idempotency-Key 已被其他路由或不同请求参数占用，拒绝冲突复用',
      });
      return { handled: true, claim: null };
    }
    if (existing.statusCode === 0) {
      reply.code(409).send({
        code: '409_CONFLICT',
        reason: 'idempotency_in_progress',
        message: '相同 Idempotency-Key 的请求正在并发执行中，请稍后重试',
      });
      return { handled: true, claim: null };
    }
    reply.code(existing.statusCode).send(existing.responseJson);
    return { handled: true, claim: null };
  };

  const claimRes = await store.claimInternalIdempotencyKey({
    tenantId: scope.tenantId,
    legalEntityId: scope.legalEntityId,
    projectId: scope.projectId,
    idempotencyKey: key,
    routeKey,
    requestHash,
  });

  if (!claimRes.claimed) {
    const { existing } = claimRes;
    if (existing.statusCode === 0) {
      const now = options.nowMs ?? Date.now();
      const createdMs = Date.parse(existing.createdAt);
      const isStale = Number.isFinite(createdMs) && now - createdMs >= inProgressTtlMs;
      if (isStale) {
        if (options.beforeStaleTakeover) {
          const preCheck = await options.beforeStaleTakeover();
          if (preCheck && 'inProgress' in preCheck && preCheck.inProgress) {
            reply.code(409).send({
              code: '409_CONFLICT',
              reason: 'idempotency_in_progress',
              message: '相同 Idempotency-Key 的投递仍在执行中，拒绝重复触发，请稍后查询状态',
            });
            return { handled: true, claim: null };
          }
          if (preCheck && 'statusCode' in preCheck) {
            // Heal the stale placeholder with the already-committed replay payload
            const tookForHeal = await store.takeoverStaleInternalIdempotencyKey({
              scope,
              idempotencyKey: key,
              routeKey,
              requestHash,
              staleAfterMs: inProgressTtlMs,
              nowMs: now,
            });
            if (tookForHeal) {
              await store.completeInternalIdempotencyKey({
                scope,
                idempotencyKey: key,
                routeKey,
                requestHash,
                statusCode: preCheck.statusCode,
                responseJson: preCheck.body,
              });
            }
            reply.code(preCheck.statusCode).send(preCheck.body);
            return { handled: true, claim: null };
          }
        }

        const takenOver = await store.takeoverStaleInternalIdempotencyKey({
          scope,
          idempotencyKey: key,
          routeKey,
          requestHash,
          staleAfterMs: inProgressTtlMs,
          nowMs: now,
        });
        if (takenOver) {
          return { handled: false, claim: makeClaim() };
        }

        // Lost race to another concurrent recovery or just-completed request -> re-read once
        const refreshed = await store.getInternalIdempotencyKey(scope, key);
        if (refreshed) {
          return handleExistingRecord(refreshed);
        }
        reply.code(409).send({
          code: '409_CONFLICT',
          reason: 'idempotency_in_progress',
          message: '相同 Idempotency-Key 的请求正在并发执行中，请稍后重试',
        });
        return { handled: true, claim: null };
      }
    }
    return handleExistingRecord(existing);
  }

  return { handled: false, claim: makeClaim() };
}
