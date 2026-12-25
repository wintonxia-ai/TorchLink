import crypto from 'node:crypto';
import type {
  CalendarInvitationAttendeeRole,
  CalendarInvitationAttendeeVisibility,
  CalendarInvitationMethod,
  CalendarInvitationPartstat,
} from '@torchlink/core-sdk';
import { normalizeValidMailboxEmail } from '../auth/host-assertion';

export const MAX_ICS_BYTES = 256 * 1024; // 256 KiB hard ceiling against memory/CPU amplification
export const MAX_INVITATION_ATTENDEES = 50;
export const TORCHLINK_ICS_PRODID = '-//TorchLink//Calendar Invite 2.16//EN';

const ILLEGAL_CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const ANY_LINEBREAK_RE = /[\r\n]/;
const SAFE_ICAL_UID_RE = /^[A-Za-z0-9._@:+-]{1,255}$/;
const SAFE_TZID_CHARS_RE = /^[A-Za-z0-9_/+.-]{1,100}$/;
const ALLOWED_RRULE_FREQS = new Set(['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY']);
const ALLOWED_RRULE_KEYS = new Set([
  'FREQ',
  'INTERVAL',
  'COUNT',
  'UNTIL',
  'BYDAY',
  'BYMONTHDAY',
  'BYMONTH',
  'WKST',
]);
const ALLOWED_WEEKDAYS = new Set(['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU']);
const BYDAY_TOKEN_RE = /^([+-]?[1-5])?(MO|TU|WE|TH|FR|SA|SU)$/;
const UNTIL_VALUE_RE = /^(\d{8}|\d{8}T\d{6}Z)$/;
const RFC5545_DATETIME_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z?)$/;
const RFC5545_DATE_ONLY_RE = /^(\d{4})(\d{2})(\d{2})$/;
const ISO_DATE_PREFIX_RE = /^(\d{4})-(\d{2})-(\d{2})(?:[T ]|$)/;

/**
 * Validates that (year, month, day, hour, minute, second) form a real Gregorian calendar
 * date-time (rejects impossible dates such as 2026-02-30 or 2026-04-31).
 */
function isRealGregorianDateTime(
  year: number,
  month: number,
  day: number,
  hour = 0,
  minute = 0,
  second = 0,
): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
    return false;
  }
  const d = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() + 1 === month &&
    d.getUTCDate() === day &&
    d.getUTCHours() === hour &&
    d.getUTCMinutes() === minute &&
    d.getUTCSeconds() === second
  );
}

function parseRfc5545DateTimeToIso(raw: string): string | null {
  const m = raw.match(RFC5545_DATETIME_RE);
  if (!m) return null;
  const year = Number.parseInt(m[1]!, 10);
  const month = Number.parseInt(m[2]!, 10);
  const day = Number.parseInt(m[3]!, 10);
  const hour = Number.parseInt(m[4]!, 10);
  const minute = Number.parseInt(m[5]!, 10);
  const second = Number.parseInt(m[6]!, 10);
  if (!isRealGregorianDateTime(year, month, day, hour, minute, second)) {
    return null;
  }
  return new Date(Date.UTC(year, month - 1, day, hour, minute, second)).toISOString();
}
const ALLOWED_PARTSTATS = new Set<CalendarInvitationPartstat>([
  'NEEDS-ACTION',
  'ACCEPTED',
  'DECLINED',
  'TENTATIVE',
]);

export class IcsValidationError extends Error {
  readonly reason: string;

  constructor(reason: string, message: string) {
    super(message);
    this.name = 'IcsValidationError';
    this.reason = reason;
  }
}

export function assertNoIllegalControlChars(value: string, fieldName: string): void {
  if (ILLEGAL_CONTROL_CHARS_RE.test(value)) {
    throw new IcsValidationError(
      'invalid_control_chars',
      `字段 ${fieldName} 包含非法控制字符，已拒绝处理`,
    );
  }
}

/**
 * Escapes RFC 5545 TEXT values (§3.3.11):
 * - Rejects illegal ASCII control characters (except CR/LF/HTAB)
 * - Escapes `\` -> `\\`, `;` -> `\;`, `,` -> `\,`, and CRLF/CR/LF -> `\n`
 * Guarantees zero CRLF / ICS property-line injection.
 */
export function escapeIcsText(raw: string, fieldName = 'text'): string {
  assertNoIllegalControlChars(raw, fieldName);
  return raw
    .replace(/\\/g, '\\\\')
    .replace(/;/g, '\\;')
    .replace(/,/g, '\\,')
    .replace(/\r\n|\r|\n/g, '\\n');
}

/**
 * Unescapes RFC 5545 TEXT values when reading inbound REPLY properties (e.g. COMMENT).
 */
export function unescapeIcsText(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1]!;
      if (next === 'n' || next === 'N') {
        out += '\n';
        i += 1;
        continue;
      }
      if (next === '\\' || next === ';' || next === ',') {
        out += next;
        i += 1;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

/**
 * Sanitizes an ICS parameter value (e.g. `CN="..."`) to strictly prevent parameter breakout
 * (`"`), CRLF line injection, or control characters.
 */
export function sanitizeIcsParamValue(raw: string, fieldName = 'param'): string {
  assertNoIllegalControlChars(raw, fieldName);
  return raw
    .replace(/\r\n|\r|\n/g, ' ')
    .replace(/"/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Validates and normalizes an RFC 5545 UID (`<= 255` chars, safe charset, zero whitespace/CRLF).
 */
export function validateOrGenerateIcalUid(rawUid?: string): string {
  if (rawUid === undefined) {
    return `tl-ics-${crypto.randomUUID()}@company.example`;
  }
  assertNoIllegalControlChars(rawUid, 'icalUid');
  if (ANY_LINEBREAK_RE.test(rawUid) || rawUid !== rawUid.trim()) {
    throw new IcsValidationError('invalid_uid', 'icalUid 不得包含换行符或首尾空白');
  }
  if (!SAFE_ICAL_UID_RE.test(rawUid)) {
    throw new IcsValidationError(
      'invalid_uid',
      'icalUid 仅允许 1–255 位安全字符（字母、数字及 . _ @ : + -）',
    );
  }
  return rawUid;
}

/**
 * Strictly validates an IANA timezone identifier via `Intl.DateTimeFormat`.
 * Rejects arbitrary strings, CRLF, whitespace, control characters, and ICS separators.
 */
export function validateIanaTzid(tzid: string): string {
  assertNoIllegalControlChars(tzid, 'tzid');
  if (ANY_LINEBREAK_RE.test(tzid) || tzid !== tzid.trim()) {
    throw new IcsValidationError('invalid_tzid', '时区 tzid 包含非法换行符或空白字符');
  }
  if (!SAFE_TZID_CHARS_RE.test(tzid)) {
    throw new IcsValidationError('invalid_tzid', `时区 tzid「${tzid}」格式非法`);
  }
  try {
    const resolved = new Intl.DateTimeFormat('en-US', { timeZone: tzid }).resolvedOptions()
      .timeZone;
    if (!resolved) {
      throw new Error('empty resolved timezone');
    }
  } catch {
    throw new IcsValidationError(
      'invalid_tzid',
      `时区 tzid「${tzid}」不是合法的 IANA 时区标识`,
    );
  }
  return tzid;
}

/**
 * Strictly validates an RFC 5545 RRULE string against a safe allowlist of directives:
 * FREQ (DAILY|WEEKLY|MONTHLY|YEARLY), INTERVAL, COUNT, UNTIL, BYDAY, BYMONTHDAY, BYMONTH, WKST.
 */
export function validateRrule(rawRrule: string): string {
  assertNoIllegalControlChars(rawRrule, 'rrule');
  if (ANY_LINEBREAK_RE.test(rawRrule) || rawRrule !== rawRrule.trim()) {
    throw new IcsValidationError('invalid_rrule', 'RRULE 不得包含换行符或首尾空白');
  }
  if (!rawRrule || rawRrule.length > 500) {
    throw new IcsValidationError('invalid_rrule', 'RRULE 长度不合法');
  }
  if (rawRrule.includes(':') || /\s/.test(rawRrule)) {
    throw new IcsValidationError('invalid_rrule', 'RRULE 不得包含冒号或空白字符');
  }

  const parts = rawRrule.split(';');
  const seenKeys = new Set<string>();
  const normalizedParts: string[] = [];

  for (const part of parts) {
    if (!part) {
      throw new IcsValidationError('invalid_rrule', 'RRULE 包含空子句');
    }
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0 || eqIdx === part.length - 1 || part.indexOf('=', eqIdx + 1) !== -1) {
      throw new IcsValidationError('invalid_rrule', `RRULE 子句格式非法：${part}`);
    }
    const key = part.slice(0, eqIdx).toUpperCase();
    const val = part.slice(eqIdx + 1).toUpperCase();

    if (!ALLOWED_RRULE_KEYS.has(key)) {
      throw new IcsValidationError('invalid_rrule', `RRULE 包含未授权指令：${key}`);
    }
    if (seenKeys.has(key)) {
      throw new IcsValidationError('invalid_rrule', `RRULE 指令重复：${key}`);
    }
    seenKeys.add(key);

    if (key === 'FREQ') {
      if (!ALLOWED_RRULE_FREQS.has(val)) {
        throw new IcsValidationError(
          'invalid_rrule',
          `RRULE FREQ 必须为 DAILY/WEEKLY/MONTHLY/YEARLY，收到：${val}`,
        );
      }
    } else if (key === 'INTERVAL' || key === 'COUNT') {
      if (!/^[1-9]\d{0,3}$/.test(val)) {
        throw new IcsValidationError('invalid_rrule', `RRULE ${key} 必须为正整数（1–9999）`);
      }
    } else if (key === 'UNTIL') {
      if (!UNTIL_VALUE_RE.test(val)) {
        throw new IcsValidationError(
          'invalid_rrule',
          `RRULE UNTIL 格式非法（含时间部分必须以 Z 结尾表示 UTC）：${val}`,
        );
      }
      if (val.length === 8) {
        const dm = val.match(RFC5545_DATE_ONLY_RE);
        if (
          !dm ||
          !isRealGregorianDateTime(
            Number.parseInt(dm[1]!, 10),
            Number.parseInt(dm[2]!, 10),
            Number.parseInt(dm[3]!, 10),
          )
        ) {
          throw new IcsValidationError('invalid_rrule', `RRULE UNTIL 日期非法：${val}`);
        }
      } else if (!parseRfc5545DateTimeToIso(val)) {
        throw new IcsValidationError('invalid_rrule', `RRULE UNTIL 时间非法：${val}`);
      }
    } else if (key === 'BYDAY') {
      const tokens = val.split(',');
      if (tokens.length === 0 || tokens.some((t) => !BYDAY_TOKEN_RE.test(t))) {
        throw new IcsValidationError('invalid_rrule', `RRULE BYDAY 取值非法：${val}`);
      }
    } else if (key === 'BYMONTHDAY') {
      const tokens = val.split(',');
      if (
        tokens.length === 0 ||
        tokens.some((t) => {
          if (!/^-?\d{1,2}$/.test(t)) return true;
          const n = Number.parseInt(t, 10);
          return n === 0 || n < -31 || n > 31;
        })
      ) {
        throw new IcsValidationError('invalid_rrule', `RRULE BYMONTHDAY 取值非法：${val}`);
      }
    } else if (key === 'BYMONTH') {
      const tokens = val.split(',');
      if (
        tokens.length === 0 ||
        tokens.some((t) => {
          if (!/^\d{1,2}$/.test(t)) return true;
          const n = Number.parseInt(t, 10);
          return n < 1 || n > 12;
        })
      ) {
        throw new IcsValidationError('invalid_rrule', `RRULE BYMONTH 取值非法：${val}`);
      }
    } else if (key === 'WKST') {
      if (!ALLOWED_WEEKDAYS.has(val)) {
        throw new IcsValidationError('invalid_rrule', `RRULE WKST 取值非法：${val}`);
      }
    }

    normalizedParts.push(`${key}=${val}`);
  }

  if (!seenKeys.has('FREQ')) {
    throw new IcsValidationError('invalid_rrule', 'RRULE 必须包含 FREQ 指令');
  }
  if (seenKeys.has('COUNT') && seenKeys.has('UNTIL')) {
    throw new IcsValidationError('invalid_rrule', 'RRULE 不可同时指定 COUNT 与 UNTIL');
  }

  return normalizedParts.join(';');
}

export function validateRecurrenceId(rawRecurrenceId: string): string {
  assertNoIllegalControlChars(rawRecurrenceId, 'recurrenceId');
  if (ANY_LINEBREAK_RE.test(rawRecurrenceId) || rawRecurrenceId !== rawRecurrenceId.trim()) {
    throw new IcsValidationError('invalid_recurrence_id', 'recurrenceId 不得包含换行符或空白');
  }
  if (RFC5545_DATETIME_RE.test(rawRecurrenceId)) {
    if (!parseRfc5545DateTimeToIso(rawRecurrenceId)) {
      throw new IcsValidationError(
        'invalid_recurrence_id',
        `recurrenceId 包含非法公历日期时间：${rawRecurrenceId}`,
      );
    }
    return rawRecurrenceId;
  }
  const dateOnlyMatch = rawRecurrenceId.match(RFC5545_DATE_ONLY_RE);
  if (dateOnlyMatch) {
    const y = Number.parseInt(dateOnlyMatch[1]!, 10);
    const m = Number.parseInt(dateOnlyMatch[2]!, 10);
    const d = Number.parseInt(dateOnlyMatch[3]!, 10);
    if (!isRealGregorianDateTime(y, m, d)) {
      throw new IcsValidationError(
        'invalid_recurrence_id',
        `recurrenceId 包含非法公历日期：${rawRecurrenceId}`,
      );
    }
    return rawRecurrenceId;
  }
  const isoPrefix = rawRecurrenceId.match(ISO_DATE_PREFIX_RE);
  if (isoPrefix) {
    const y = Number.parseInt(isoPrefix[1]!, 10);
    const m = Number.parseInt(isoPrefix[2]!, 10);
    const d = Number.parseInt(isoPrefix[3]!, 10);
    if (!isRealGregorianDateTime(y, m, d)) {
      throw new IcsValidationError(
        'invalid_recurrence_id',
        `recurrenceId 包含非法公历日期：${rawRecurrenceId}`,
      );
    }
  }
  const parsed = Date.parse(rawRecurrenceId);
  if (!Number.isFinite(parsed)) {
    throw new IcsValidationError('invalid_recurrence_id', 'recurrenceId 必须为合法时间戳');
  }
  return new Date(parsed).toISOString();
}

export function validateStartAndEndIso(startIso: string, endIso: string): {
  startDate: Date;
  endDate: Date;
} {
  assertNoIllegalControlChars(startIso, 'startIso');
  assertNoIllegalControlChars(endIso, 'endIso');
  if (ANY_LINEBREAK_RE.test(startIso) || ANY_LINEBREAK_RE.test(endIso)) {
    throw new IcsValidationError('invalid_time_range', '起止时间不得包含换行符');
  }
  const startMs = Date.parse(startIso);
  const endMs = Date.parse(endIso);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) {
    throw new IcsValidationError('invalid_time_range', 'startIso / endIso 必须为合法 ISO 8601 时间');
  }
  if (startMs >= endMs) {
    throw new IcsValidationError('invalid_time_range', '日程结束时间 endIso 必须晚于开始时间 startIso');
  }
  return { startDate: new Date(startMs), endDate: new Date(endMs) };
}

/**
 * RFC 5545 §3.1 content line folding strictly by UTF-8 octet length (<= 75 octets per physical line).
 * Iterates over Unicode code points (`for...of`) so multi-byte UTF-8 sequences (e.g. Chinese)
 * and UTF-16 surrogate pairs are NEVER split across fold boundaries.
 */
export function foldIcsLineUtf8(line: string, maxOctets = 75): string {
  if (Buffer.byteLength(line, 'utf8') <= maxOctets) {
    return line;
  }
  const segments: string[] = [];
  let current = '';
  let currentBytes = 0;
  let limit = maxOctets;

  for (const ch of line) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (current.length > 0 && currentBytes + chBytes > limit) {
      segments.push(current);
      current = ch;
      currentBytes = chBytes;
      // Subsequent lines start with a single ASCII space (1 octet), so content budget is maxOctets - 1
      limit = maxOctets - 1;
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }
  if (current.length > 0) {
    segments.push(current);
  }
  return segments.join('\r\n ');
}

function isUtcTimezone(tzid: string): boolean {
  const upper = tzid.trim().toUpperCase();
  return upper === 'UTC' || upper === 'ETC/UTC' || upper === 'GMT' || upper === 'ETC/GMT';
}

function formatUtcIcsDateTime(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `T${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`
  );
}

function getZonedDateParts(
  date: Date,
  tzid: string,
): {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
} {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: tzid,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const parts = fmt.formatToParts(date);
  const getNum = (type: string) =>
    Number.parseInt(parts.find((p) => p.type === type)?.value ?? '0', 10);
  return {
    year: getNum('year'),
    month: getNum('month'),
    day: getNum('day'),
    hour: getNum('hour') % 24,
    minute: getNum('minute'),
    second: getNum('second'),
  };
}

function formatZonedIcsDateTime(date: Date, tzid: string): string {
  const p = getZonedDateParts(date, tzid);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${p.year}${pad(p.month)}${pad(p.day)}T${pad(p.hour)}${pad(p.minute)}${pad(p.second)}`;
}

function getTimezoneOffsetMinutes(date: Date, tzid: string): number {
  const p = getZonedDateParts(date, tzid);
  const asUtcMs = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  const actualMs = Date.UTC(
    date.getUTCFullYear(),
    date.getUTCMonth(),
    date.getUTCDate(),
    date.getUTCHours(),
    date.getUTCMinutes(),
    date.getUTCSeconds(),
  );
  return Math.round((asUtcMs - actualMs) / 60_000);
}

function formatIcsUtcOffset(offsetMinutes: number): string {
  const sign = offsetMinutes >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMinutes);
  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
  const mm = String(abs % 60).padStart(2, '0');
  return `${sign}${hh}${mm}`;
}

function getTimezoneShortName(date: Date, tzid: string): string {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tzid,
      timeZoneName: 'short',
    }).formatToParts(date);
    const raw = parts.find((p) => p.type === 'timeZoneName')?.value ?? '';
    const cleaned = raw.replace(/[^A-Za-z0-9+-]/g, '');
    return cleaned || tzid.split('/').pop() || 'LOCAL';
  } catch {
    return 'LOCAL';
  }
}

/**
 * Generates an RFC 5545 compliant VTIMEZONE component for any valid non-UTC IANA TZID.
 */
export function buildVTimezoneLines(tzid: string, referenceDate: Date): string[] {
  if (isUtcTimezone(tzid)) {
    return [];
  }
  const year = referenceDate.getUTCFullYear();
  const janDate = new Date(Date.UTC(year, 0, 15, 12, 0, 0));
  const julDate = new Date(Date.UTC(year, 6, 15, 12, 0, 0));
  const janOffset = getTimezoneOffsetMinutes(janDate, tzid);
  const julOffset = getTimezoneOffsetMinutes(julDate, tzid);

  const lines: string[] = ['BEGIN:VTIMEZONE', `TZID:${tzid}`, `X-LIC-LOCATION:${tzid}`];

  if (janOffset === julOffset) {
    const offsetStr = formatIcsUtcOffset(janOffset);
    const tzName = tzid === 'Asia/Shanghai' ? 'CST' : getTimezoneShortName(referenceDate, tzid);
    lines.push(
      'BEGIN:STANDARD',
      `TZOFFSETFROM:${offsetStr}`,
      `TZOFFSETTO:${offsetStr}`,
      `TZNAME:${tzName}`,
      'DTSTART:19700101T000000',
      'END:STANDARD',
    );
  } else {
    const stdIsJan = janOffset < julOffset;
    const stdOffset = stdIsJan ? janOffset : julOffset;
    const dstOffset = stdIsJan ? julOffset : janOffset;
    const stdStr = formatIcsUtcOffset(stdOffset);
    const dstStr = formatIcsUtcOffset(dstOffset);
    const stdName = getTimezoneShortName(stdIsJan ? janDate : julDate, tzid);
    const dstName = getTimezoneShortName(stdIsJan ? julDate : janDate, tzid);
    lines.push(
      'BEGIN:STANDARD',
      `TZOFFSETFROM:${dstStr}`,
      `TZOFFSETTO:${stdStr}`,
      `TZNAME:${stdName}`,
      `DTSTART:${stdIsJan ? '19701101T020000' : '19700401T020000'}`,
      'END:STANDARD',
      'BEGIN:DAYLIGHT',
      `TZOFFSETFROM:${stdStr}`,
      `TZOFFSETTO:${dstStr}`,
      `TZNAME:${dstName}`,
      `DTSTART:${stdIsJan ? '19700308T020000' : '19701001T020000'}`,
      'END:DAYLIGHT',
    );
  }

  lines.push('END:VTIMEZONE');
  return lines;
}

export interface NormalizedInvitationAttendee {
  email: string;
  name: string;
  role: CalendarInvitationAttendeeRole;
}

export interface BuildCalendarInvitationIcsInput {
  icalUid: string;
  sequence: number;
  method: CalendarInvitationMethod;
  title: string;
  description?: string;
  location?: string;
  startIso: string;
  endIso: string;
  tzid: string;
  rrule?: string | null;
  recurrenceId?: string | null;
  organizerEmail: string;
  organizerName?: string;
  attendees: NormalizedInvitationAttendee[];
  dtstamp?: Date;
}

/**
 * Computes the deterministic SHA-256 `previewDigest` binding all invitation parameters
 * (including organizerName, attendeeVisibility, and sorted attendees) so any post-preview
 * tampering fails closed with 409_CONFLICT.
 */
export function computeCalendarInvitationPreviewDigest(input: {
  icalUid: string;
  sequence: number;
  method: CalendarInvitationMethod;
  title: string;
  description?: string;
  location?: string;
  startIso: string;
  endIso: string;
  tzid: string;
  rrule?: string | null;
  recurrenceId?: string | null;
  organizerEmail: string;
  organizerName?: string;
  attendeeVisibility?: CalendarInvitationAttendeeVisibility;
  attendees: NormalizedInvitationAttendee[];
}): string {
  const sortedAttendees = [...input.attendees]
    .map((a) => ({
      email: a.email.trim().toLowerCase(),
      name: a.name.trim(),
      role: a.role,
    }))
    .sort((a, b) => a.email.localeCompare(b.email));

  const canonical = JSON.stringify({
    icalUid: input.icalUid,
    sequence: input.sequence,
    method: input.method,
    title: input.title,
    description: input.description ?? '',
    location: input.location ?? '',
    startIso: new Date(Date.parse(input.startIso)).toISOString(),
    endIso: new Date(Date.parse(input.endIso)).toISOString(),
    tzid: input.tzid,
    rrule: input.rrule ?? null,
    recurrenceId: input.recurrenceId ?? null,
    organizerEmail: input.organizerEmail.trim().toLowerCase(),
    organizerName: (input.organizerName ?? '').trim(),
    attendeeVisibility: input.attendeeVisibility ?? 'isolated',
    attendees: sortedAttendees,
  });

  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Generates an RFC 5545 / RFC 6047 compliant VCALENDAR string with strict escaping,
 * IANA VTIMEZONE, RRULE allowlist, and UTF-8 75-octet safe CRLF folding.
 */
export function buildCalendarInvitationIcs(input: BuildCalendarInvitationIcsInput): string {
  const uid = validateOrGenerateIcalUid(input.icalUid);
  if (!Number.isSafeInteger(input.sequence) || input.sequence < 0) {
    throw new IcsValidationError('invalid_sequence', 'SEQUENCE 必须为非负整数');
  }
  const tzid = validateIanaTzid(input.tzid);
  const { startDate, endDate } = validateStartAndEndIso(input.startIso, input.endIso);
  const normalizedRrule = input.rrule ? validateRrule(input.rrule) : null;
  const normalizedRecurrenceId = input.recurrenceId
    ? validateRecurrenceId(input.recurrenceId)
    : null;

  const organizerEmail = normalizeValidMailboxEmail(input.organizerEmail);
  if (!organizerEmail) {
    throw new IcsValidationError('invalid_organizer', '组织者邮箱地址无效');
  }
  const organizerCn = sanitizeIcsParamValue(
    input.organizerName?.trim() || organizerEmail,
    'organizerName',
  );

  if (input.attendees.length === 0 || input.attendees.length > MAX_INVITATION_ATTENDEES) {
    throw new IcsValidationError(
      'invalid_attendees',
      `参会人数必须在 1–${MAX_INVITATION_ATTENDEES} 人之间`,
    );
  }

  const dtstamp = formatUtcIcsDateTime(input.dtstamp ?? new Date());
  const useUtc = isUtcTimezone(tzid);
  const dtStartLine = useUtc
    ? `DTSTART:${formatUtcIcsDateTime(startDate)}`
    : `DTSTART;TZID=${tzid}:${formatZonedIcsDateTime(startDate, tzid)}`;
  const dtEndLine = useUtc
    ? `DTEND:${formatUtcIcsDateTime(endDate)}`
    : `DTEND;TZID=${tzid}:${formatZonedIcsDateTime(endDate, tzid)}`;

  const lines: string[] = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    `PRODID:${TORCHLINK_ICS_PRODID}`,
    'CALSCALE:GREGORIAN',
    `METHOD:${input.method}`,
    ...buildVTimezoneLines(tzid, startDate),
    'BEGIN:VEVENT',
    `UID:${uid}`,
    `DTSTAMP:${dtstamp}`,
    `SEQUENCE:${input.sequence}`,
    `STATUS:${input.method === 'CANCEL' ? 'CANCELLED' : 'CONFIRMED'}`,
    `ORGANIZER;CN="${organizerCn}":mailto:${organizerEmail}`,
    dtStartLine,
    dtEndLine,
    `SUMMARY:${escapeIcsText(input.title, 'title')}`,
  ];

  if (input.description && input.description.length > 0) {
    lines.push(`DESCRIPTION:${escapeIcsText(input.description, 'description')}`);
  }
  if (input.location && input.location.length > 0) {
    lines.push(`LOCATION:${escapeIcsText(input.location, 'location')}`);
  }
  if (normalizedRrule) {
    lines.push(`RRULE:${normalizedRrule}`);
  }
  if (normalizedRecurrenceId) {
    if (RFC5545_DATETIME_RE.test(normalizedRecurrenceId)) {
      lines.push(`RECURRENCE-ID:${normalizedRecurrenceId}`);
    } else if (RFC5545_DATE_ONLY_RE.test(normalizedRecurrenceId)) {
      lines.push(`RECURRENCE-ID;VALUE=DATE:${normalizedRecurrenceId}`);
    } else {
      const recDate = new Date(Date.parse(normalizedRecurrenceId));
      lines.push(
        useUtc
          ? `RECURRENCE-ID:${formatUtcIcsDateTime(recDate)}`
          : `RECURRENCE-ID;TZID=${tzid}:${formatZonedIcsDateTime(recDate, tzid)}`,
      );
    }
  }

  const rsvpFlag = input.method === 'CANCEL' ? 'FALSE' : 'TRUE';
  for (const att of input.attendees) {
    const attEmail = normalizeValidMailboxEmail(att.email);
    if (!attEmail) {
      throw new IcsValidationError('invalid_attendee_email', `参会人邮箱非法：${att.email}`);
    }
    const attCn = sanitizeIcsParamValue(att.name?.trim() || attEmail, 'attendeeName');
    lines.push(
      `ATTENDEE;CN="${attCn}";ROLE=${att.role};PARTSTAT=NEEDS-ACTION;RSVP=${rsvpFlag}:mailto:${attEmail}`,
    );
  }

  lines.push('END:VEVENT', 'END:VCALENDAR');
  return `${lines.map((line) => foldIcsLineUtf8(line)).join('\r\n')}\r\n`;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Builds human-readable Chinese plain text and HTML summary cards for the iMIP email body.
 * Both bodyText and bodyHtml follow the exact same disclosure scope: when `attendeeSummary`
 * is omitted (e.g., isolated external recipient), neither text nor HTML reveals headcount splits.
 */
export function buildInvitationEmailBodies(input: {
  method: CalendarInvitationMethod;
  title: string;
  description?: string;
  location?: string;
  startIso: string;
  endIso: string;
  tzid: string;
  rrule?: string | null;
  organizerEmail: string;
  organizerName: string;
  attendeeSummary?: string;
}): { subject: string; bodyText: string; bodyHtml: string } {
  const isCancel = input.method === 'CANCEL';
  const safeTitle = input.title.replace(/[\r\n]+/g, ' ').trim();
  const subject = isCancel ? `会议取消通知：${safeTitle}` : `会议邀请：${safeTitle}`;

  const fmtTime = (iso: string) => {
    try {
      const d = new Date(Date.parse(iso));
      return new Intl.DateTimeFormat('zh-CN', {
        timeZone: input.tzid,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23',
      }).format(d);
    } catch {
      return iso;
    }
  };
  const timeRangeLabel = `${fmtTime(input.startIso)} – ${fmtTime(input.endIso)} (${input.tzid})`;
  const safeAttendeeSummary = input.attendeeSummary?.trim() ?? '';

  const textLines = [
    isCancel ? '【日程取消通知】以下会议已由组织者取消：' : '【日程邀请】您收到一份日程邀约，可在邮件客户端中直接选择接受/暂定/拒绝：',
    `主题：${safeTitle}`,
    `时间：${timeRangeLabel}`,
    `组织者：${input.organizerName} <${input.organizerEmail}>`,
  ];
  if (input.location?.trim()) {
    textLines.push(`地点：${input.location.trim()}`);
  }
  if (input.rrule) {
    textLines.push(`重复规则：${input.rrule}`);
  }
  if (safeAttendeeSummary) {
    textLines.push(`参会概况：${safeAttendeeSummary}`);
  }
  if (input.description?.trim()) {
    textLines.push('', '会议说明：', input.description.trim());
  }

  const badgeText = isCancel ? '日程取消通知' : '日程邀请';
  const badgeColor = isCancel ? '#dc2626' : '#0f766e';
  const descHtml = input.description?.trim()
    ? `<p style="margin:12px 0 0;color:#334155;white-space:pre-wrap;">${escapeHtml(input.description.trim())}</p>`
    : '';
  const locHtml = input.location?.trim()
    ? `<tr><td style="padding:4px 12px 4px 0;color:#64748b;">地点</td><td style="padding:4px 0;color:#0f172a;">${escapeHtml(input.location.trim())}</td></tr>`
    : '';
  const rruleHtml = input.rrule
    ? `<tr><td style="padding:4px 12px 4px 0;color:#64748b;">重复</td><td style="padding:4px 0;color:#0f172a;">${escapeHtml(input.rrule)}</td></tr>`
    : '';
  const summaryHtml = safeAttendeeSummary
    ? `<tr><td style="padding:4px 12px 4px 0;color:#64748b;">参会概况</td><td style="padding:4px 0;color:#0f172a;">${escapeHtml(safeAttendeeSummary)}</td></tr>`
    : '';

  const bodyHtml = [
    '<div style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:600px;border:1px solid #e2e8f0;border-radius:10px;padding:18px;background:#ffffff;">',
    `<div style="display:inline-block;padding:2px 10px;border-radius:999px;background:${badgeColor};color:#ffffff;font-size:12px;font-weight:600;">${badgeText}</div>`,
    `<h2 style="margin:10px 0 12px;font-size:18px;color:#0f172a;">${escapeHtml(safeTitle)}</h2>`,
    '<table style="border-collapse:collapse;font-size:14px;">',
    `<tr><td style="padding:4px 12px 4px 0;color:#64748b;">时间</td><td style="padding:4px 0;color:#0f172a;">${escapeHtml(timeRangeLabel)}</td></tr>`,
    `<tr><td style="padding:4px 12px 4px 0;color:#64748b;">组织者</td><td style="padding:4px 0;color:#0f172a;">${escapeHtml(input.organizerName)} &lt;${escapeHtml(input.organizerEmail)}&gt;</td></tr>`,
    locHtml,
    rruleHtml,
    summaryHtml,
    '</table>',
    descHtml,
    '</div>',
  ].join('');

  return {
    subject,
    bodyText: textLines.join('\n'),
    bodyHtml,
  };
}

/* ==================== INBOUND METHOD:REPLY PARSER ==================== */

export interface ParsedIcsReplyAttendee {
  email: string;
  partstat: CalendarInvitationPartstat;
  cn?: string;
}

export type ParseInboundIcsReplyResult =
  | {
      ok: true;
      uid: string;
      sequence: number;
      replyDtstampIso?: string;
      comment?: string;
      attendees: ParsedIcsReplyAttendee[];
    }
  | {
      ok: false;
      reason:
        | 'ics_too_large'
        | 'not_vcalendar'
        | 'not_reply_method'
        | 'missing_vevent'
        | 'multiple_vevents'
        | 'invalid_uid'
        | 'invalid_sequence'
        | 'no_valid_attendees';
    };

/**
 * Splits an ICS content line `NAME;PARAM1=V1;PARAM2="V2":VALUE` safely respecting double-quoted parameters.
 */
function parseIcsContentLine(line: string): {
  name: string;
  params: Record<string, string>;
  value: string;
} | null {
  let inQuotes = false;
  let colonIdx = -1;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === ':' && !inQuotes) {
      colonIdx = i;
      break;
    }
  }
  if (colonIdx <= 0) return null;

  const headerPart = line.slice(0, colonIdx);
  const value = line.slice(colonIdx + 1);

  // Split headerPart by `;` outside quotes
  const tokens: string[] = [];
  let tokenStart = 0;
  inQuotes = false;
  for (let i = 0; i < headerPart.length; i += 1) {
    const ch = headerPart[i]!;
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === ';' && !inQuotes) {
      tokens.push(headerPart.slice(tokenStart, i));
      tokenStart = i + 1;
    }
  }
  tokens.push(headerPart.slice(tokenStart));

  const name = tokens[0]?.trim().toUpperCase() ?? '';
  if (!name) return null;

  const params: Record<string, string> = {};
  for (let i = 1; i < tokens.length; i += 1) {
    const rawParam = tokens[i]!.trim();
    const eqIdx = rawParam.indexOf('=');
    if (eqIdx <= 0) continue;
    const pKey = rawParam.slice(0, eqIdx).trim().toUpperCase();
    let pVal = rawParam.slice(eqIdx + 1).trim();
    if (pVal.startsWith('"') && pVal.endsWith('"') && pVal.length >= 2) {
      pVal = pVal.slice(1, -1);
    }
    params[pKey] = pVal;
  }

  return { name, params, value };
}

/**
 * Strictly parses an inbound RFC 5545 / RFC 6047 `METHOD:REPLY` iCalendar payload:
 * - Rejects payloads > 256 KiB BEFORE unfolding/parsing (anti-DoS).
 * - Unfolds RFC 5545 continuation lines (`\r?\n[ \t]`).
 * - Requires `METHOD:REPLY`, valid `VEVENT`, valid `UID`, non-negative integer `SEQUENCE` (default 0),
 *   and at least one valid `ATTENDEE` with `PARTSTAT` in `ACCEPTED|DECLINED|TENTATIVE|NEEDS-ACTION`.
 * - Ignores nested `VALARM` sub-components.
 */
export function parseInboundIcsReply(rawIcs: string): ParseInboundIcsReplyResult {
  if (typeof rawIcs !== 'string' || rawIcs.length === 0) {
    return { ok: false, reason: 'not_vcalendar' };
  }
  if (Buffer.byteLength(rawIcs, 'utf8') > MAX_ICS_BYTES) {
    return { ok: false, reason: 'ics_too_large' };
  }

  // RFC 5545 §3.1 unfolding
  const unfolded = rawIcs.replace(/\r?\n[ \t]/g, '');
  const rawLines = unfolded.split(/\r?\n/);

  const componentStack: string[] = [];
  let sawVCalendar = false;
  let method: string | null = null;
  let veventCount = 0;

  let uid: string | null = null;
  let sequence = 0;
  let sequenceInvalid = false;
  let replyDtstampIso: string | undefined;
  let comment: string | undefined;
  const attendees: ParsedIcsReplyAttendee[] = [];

  for (const rawLine of rawLines) {
    const line = rawLine.trimEnd();
    if (!line) continue;

    const parsed = parseIcsContentLine(line);
    if (!parsed) continue;

    const { name, params, value } = parsed;
    const valUpper = value.trim().toUpperCase();

    if (name === 'BEGIN') {
      if (componentStack.length === 0 && valUpper === 'VCALENDAR') {
        sawVCalendar = true;
        componentStack.push('VCALENDAR');
      } else if (componentStack.length > 0) {
        if (
          componentStack.length === 1 &&
          componentStack[0] === 'VCALENDAR' &&
          valUpper === 'VEVENT'
        ) {
          veventCount += 1;
          if (veventCount > 1) {
            return { ok: false, reason: 'multiple_vevents' };
          }
        }
        componentStack.push(valUpper);
      }
      continue;
    }

    if (name === 'END') {
      if (componentStack.length > 0 && componentStack[componentStack.length - 1] === valUpper) {
        componentStack.pop();
        if (valUpper === 'VCALENDAR' && componentStack.length === 0) {
          break;
        }
      }
      continue;
    }

    if (!sawVCalendar || componentStack.length === 0) continue;

    // P2-3: Only read top-level VCALENDAR METHOD (never nested components)
    if (componentStack.length === 1 && componentStack[0] === 'VCALENDAR') {
      if (name === 'METHOD') {
        method = valUpper;
      }
      continue;
    }

    // Only read direct VEVENT properties (ignoring nested VALARM / VTIMEZONE / etc.)
    const isDirectVEvent =
      componentStack.length === 2 &&
      componentStack[0] === 'VCALENDAR' &&
      componentStack[1] === 'VEVENT';
    if (!isDirectVEvent) continue;

    if (name === 'UID') {
      const candidateUid = value.trim();
      if (SAFE_ICAL_UID_RE.test(candidateUid)) {
        uid = candidateUid;
      }
    } else if (name === 'SEQUENCE') {
      const seqRaw = value.trim();
      if (!/^\d{1,9}$/.test(seqRaw)) {
        sequenceInvalid = true;
      } else {
        sequence = Number.parseInt(seqRaw, 10);
      }
    } else if (name === 'DTSTAMP') {
      const parsedIso = parseRfc5545DateTimeToIso(value.trim());
      if (parsedIso) {
        replyDtstampIso = parsedIso;
      }
    } else if (name === 'COMMENT') {
      const unescaped = unescapeIcsText(value).trim();
      if (unescaped.length > 0 && !ILLEGAL_CONTROL_CHARS_RE.test(unescaped)) {
        comment = unescaped.slice(0, 1000);
      }
    } else if (name === 'ATTENDEE') {
      const partstatRaw = (params.PARTSTAT ?? '').trim().toUpperCase() as CalendarInvitationPartstat;
      if (!ALLOWED_PARTSTATS.has(partstatRaw)) continue;

      const mailtoStripped = value.trim().replace(/^mailto:/i, '').trim();
      const email = normalizeValidMailboxEmail(mailtoStripped);
      if (!email) continue;

      attendees.push({
        email,
        partstat: partstatRaw,
        ...(params.CN ? { cn: params.CN.trim() } : {}),
      });
    }
  }

  if (!sawVCalendar) {
    return { ok: false, reason: 'not_vcalendar' };
  }
  if (method !== 'REPLY') {
    return { ok: false, reason: 'not_reply_method' };
  }
  if (veventCount === 0) {
    return { ok: false, reason: 'missing_vevent' };
  }
  if (!uid) {
    return { ok: false, reason: 'invalid_uid' };
  }
  if (sequenceInvalid || !Number.isSafeInteger(sequence) || sequence < 0) {
    return { ok: false, reason: 'invalid_sequence' };
  }
  if (attendees.length === 0) {
    return { ok: false, reason: 'no_valid_attendees' };
  }

  return {
    ok: true,
    uid,
    sequence,
    ...(replyDtstampIso !== undefined ? { replyDtstampIso } : {}),
    ...(comment !== undefined ? { comment } : {}),
    attendees,
  };
}
