/**
 * V2.21 P0-2: Strict fail-closed RFC 5322 mail header validation shared across
 * Bot Gateway (`bot-gateway.ts`) and Stalwart Kernel Adapter (`stalwart-kernel-adapter.ts`).
 *
 * Blocks CR/LF/NUL/control-char header injection and malformed/nested angle-bracket injection
 * across `Message-ID`, `In-Reply-To`, `References`, and `Subject`.
 */

const ASCII_CTRL_RE = /[\x00-\x1f\x7f]/;
const BARE_RFC_MESSAGE_ID_RE = /^[^\s<>@]+@[^\s<>@]+$/;
export const MAX_RFC_MESSAGE_ID_LENGTH = 256;
export const MAX_REFERENCES_COUNT = 20;
export const MAX_REFERENCES_TOTAL_CHARS = 4096;
export const MAX_MAIL_SUBJECT_LENGTH = 500;

/**
 * Validates and normalizes an RFC 5322 Message-ID / In-Reply-To / References item.
 * - Rejects any ASCII control character (`\x00-\x1f`, `\x7f`), whitespace, or embedded `<`/`>`.
 * - Strips at most one matching outer `<...>` pair (unmatched `<` or `>` is rejected).
 * - Requires bare ID length `1..256` matching `^[^\s<>@]+@[^\s<>@]+$`.
 * Returns the clean bare `id@domain` string, or `null` if invalid.
 */
export function validateAndNormalizeRfcMessageId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  if (raw.length === 0 || ASCII_CTRL_RE.test(raw)) return null;
  if (/[\s]/.test(raw)) return null;

  let bare = raw;
  const startsWithLt = bare.startsWith('<');
  const endsWithGt = bare.endsWith('>');
  if (startsWithLt !== endsWithGt) {
    return null;
  }
  if (startsWithLt && endsWithGt) {
    bare = bare.slice(1, -1);
  }

  if (bare.length === 0 || bare.length > MAX_RFC_MESSAGE_ID_LENGTH) {
    return null;
  }
  if (bare.includes('<') || bare.includes('>')) {
    return null;
  }
  if (!BARE_RFC_MESSAGE_ID_RE.test(bare)) {
    return null;
  }
  return bare;
}

/**
 * Formats a validated RFC 5322 Message-ID wrapped in `<...>`, or returns `null` if invalid.
 */
export function formatBracketedRfcMessageId(raw: unknown): string | null {
  const bare = validateAndNormalizeRfcMessageId(raw);
  return bare ? `<${bare}>` : null;
}

/**
 * Sanitizes a list of RFC 5322 `References` entries:
 * - Drops any invalid/injected entries via `validateAndNormalizeRfcMessageId`
 * - Deduplicates case-insensitively while preserving order
 * - Caps at `maxCount` (default 20, retaining most recent) and `maxTotalChars` (default 4096)
 * Returns bare `id@domain` strings (or bracketed when `bracketed === true`).
 */
export function sanitizeReferencesHeaderList(
  rawList: readonly unknown[],
  options?: { maxCount?: number; maxTotalChars?: number; bracketed?: boolean },
): string[] {
  const maxCount = Math.max(1, Math.min(options?.maxCount ?? MAX_REFERENCES_COUNT, MAX_REFERENCES_COUNT));
  const maxTotalChars = Math.max(
    64,
    Math.min(options?.maxTotalChars ?? MAX_REFERENCES_TOTAL_CHARS, MAX_REFERENCES_TOTAL_CHARS),
  );
  const bracketed = options?.bracketed ?? false;

  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const item of rawList) {
    const bare = validateAndNormalizeRfcMessageId(item);
    if (!bare) continue;
    const key = bare.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(bracketed ? `<${bare}>` : bare);
  }

  const sliced = deduped.length > maxCount ? deduped.slice(-maxCount) : deduped;
  const bounded: string[] = [];
  let totalChars = 0;
  // Keep most-recent references within total byte/char budget
  for (let i = sliced.length - 1; i >= 0; i -= 1) {
    const entry = sliced[i]!;
    const addedLen = entry.length + (bounded.length > 0 ? 1 : 0) + (bracketed ? 0 : 2);
    if (totalChars + addedLen > maxTotalChars) {
      break;
    }
    totalChars += addedLen;
    bounded.unshift(entry);
  }
  return bounded;
}

/**
 * Strictly validates an email `Subject` header against ASCII control chars (incl. CR/LF/NUL) and max length.
 */
export function isValidMailSubject(subject: unknown, maxLen = MAX_MAIL_SUBJECT_LENGTH): boolean {
  if (typeof subject !== 'string') return false;
  if (subject.length > maxLen) return false;
  return !ASCII_CTRL_RE.test(subject);
}
