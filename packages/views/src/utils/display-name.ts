export const MAX_HUMAN_DISPLAY_NAME_LENGTH = 80;

const DISPLAY_NAME_CONTROL_OR_LINE_SEP_PATTERN = /[\r\n\x00-\x1F\x7F\u2028\u2029]/;

const TECHNICAL_USER_ID_PATTERN =
  /^(?:local[-_]?user[-_]?|usr[-_]|user[-_]|uid[-_]|prn[-_]|acct[-_]|member[-_]|cuid[-_]|tl\d*[-_]|sso:)/i;

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const HEX32_UUID_PATTERN = /^[0-9a-f]{32}$/i;

const EMBEDDED_UUID_ANY_PATTERN =
  /(?:^|[^0-9a-f])(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})(?=$|[^0-9a-f])/i;

const EMBEDDED_UUID_REPLACE_PATTERN =
  /\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})\b/gi;

const LEADING_UUID_EMAIL_PATTERN =
  /^\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})\s*(?:[(（<]\s*([^)）>]+?)\s*[)）>])?\s*$/i;

const LEADING_TECH_ID_EMAIL_PATTERN =
  /^\s*((?:local[-_]?user[-_]?|usr[-_]|user[-_]|uid[-_]|prn[-_]|acct[-_]|member[-_]|cuid[-_]|tl\d*[-_])[a-z0-9._:@-]*)\s*(?:[(（<]\s*([^)）>]+?)\s*[)）>])?\s*$/i;

function truncateByCodePoints(value: string, maxLength = MAX_HUMAN_DISPLAY_NAME_LENGTH): string {
  const chars = Array.from(value);
  return chars.length > maxLength ? chars.slice(0, maxLength).join('').trim() : value.trim();
}

/**
 * Returns true when a display name looks like or embeds an internal technical identifier
 * (e.g. `local-user-0`, `usr_123`, `user-abc`, 36-char hyphenated UUID, 32-char bare hex UUID,
 * or matches raw `userId` with ASCII digits/hyphens/underscores) rather than a human-readable name.
 */
export function isTechnicalUserId(value?: string | null, userId?: string | null): boolean {
  if (typeof value !== 'string') return true;
  if (DISPLAY_NAME_CONTROL_OR_LINE_SEP_PATTERN.test(value)) return true;
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (TECHNICAL_USER_ID_PATTERN.test(trimmed)) return true;
  if (UUID_PATTERN.test(trimmed)) return true;
  if (HEX32_UUID_PATTERN.test(trimmed)) return true;
  if (EMBEDDED_UUID_ANY_PATTERN.test(trimmed)) return true;
  const trimmedUserId = userId?.trim();
  if (
    trimmedUserId &&
    trimmed.toLowerCase() === trimmedUserId.toLowerCase() &&
    /^[a-z0-9._:@-]+$/i.test(trimmed) &&
    /[\d_-]/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

/**
 * Formats the human sender display name for UI display:
 * - Never exposes raw internal IDs such as `local-user-0` or UUIDs (maps them to "本人").
 * - Caps length by Unicode code points to `MAX_HUMAN_DISPLAY_NAME_LENGTH` (80) and re-checks `isTechnicalUserId`.
 */
export function formatHumanDisplayName(name?: string | null, userId?: string | null): string {
  if (isTechnicalUserId(name, userId)) {
    return '本人';
  }
  const bounded = truncateByCodePoints(name!.trim());
  if (!bounded || isTechnicalUserId(bounded, userId)) {
    return '本人';
  }
  return bounded;
}

function deriveCleanEmailDisplay(email?: string | null): string {
  const trimmed = email?.trim() ?? '';
  if (!trimmed || DISPLAY_NAME_CONTROL_OR_LINE_SEP_PATTERN.test(trimmed)) return '企业成员';
  const atIdx = trimmed.indexOf('@');
  if (atIdx > 0) {
    const localPart = trimmed.slice(0, atIdx).trim();
    if (localPart && !isTechnicalUserId(localPart)) {
      return trimmed;
    }
    return '企业成员';
  }
  return isTechnicalUserId(trimmed) ? '企业成员' : trimmed;
}

/**
 * Defensive rendering sanitizer for thread `fromName` and message `senderDisplay`:
 * - Scrubs 36-char hyphenated UUIDs, 32-char bare hex UUIDs, embedded UUIDs (e.g. `user <uuid>`),
 *   and technical user IDs (including historical DB strings such as
 *   `d06b0001-45d2-4734-bfc1-b01a1423193d (qa-lead@company.example)` and
 *   `d06b000145d24734bfc1b01a1423193d（qa-lead@company.example）`), displaying the clean email
 *   address or friendly prefix instead.
 * - Caps length by Unicode code points to `MAX_HUMAN_DISPLAY_NAME_LENGTH` (80) and re-checks `isTechnicalUserId`.
 */
export function sanitizeSenderDisplayName(
  rawName?: string | null,
  email?: string | null,
): string {
  if (typeof rawName !== 'string' || DISPLAY_NAME_CONTROL_OR_LINE_SEP_PATTERN.test(rawName)) {
    return deriveCleanEmailDisplay(email);
  }
  const trimmed = rawName.trim();
  if (!trimmed) {
    return deriveCleanEmailDisplay(email);
  }

  // Handle "发往 <uuid>..." sent-thread prefixes defensively
  if (trimmed.startsWith('发往 ')) {
    const target = trimmed.slice(3).trim();
    const cleanedTarget = sanitizeSenderDisplayName(target, email);
    return truncateByCodePoints(`发往 ${cleanedTarget}`);
  }

  const uuidPair = trimmed.match(LEADING_UUID_EMAIL_PATTERN);
  if (uuidPair) {
    return deriveCleanEmailDisplay(uuidPair[2] || email);
  }

  const techPair = trimmed.match(LEADING_TECH_ID_EMAIL_PATTERN);
  if (techPair) {
    return deriveCleanEmailDisplay(techPair[2] || email);
  }

  let candidate = trimmed;
  if (EMBEDDED_UUID_ANY_PATTERN.test(trimmed)) {
    const fallback = deriveCleanEmailDisplay(email);
    const stripped = trimmed
      .replace(EMBEDDED_UUID_REPLACE_PATTERN, '')
      .replace(/\s{2,}/g, ' ')
      .trim();
    if (
      !stripped ||
      /^(?:user|usr|uid|member|acct|local[-_]?user|id)$/i.test(stripped) ||
      isTechnicalUserId(stripped)
    ) {
      return fallback;
    }
    candidate = trimmed.replace(EMBEDDED_UUID_REPLACE_PATTERN, fallback);
  } else if (isTechnicalUserId(trimmed)) {
    return deriveCleanEmailDisplay(email);
  }

  const bounded = truncateByCodePoints(candidate);
  if (!bounded || isTechnicalUserId(bounded)) {
    return deriveCleanEmailDisplay(email);
  }
  return bounded;
}
