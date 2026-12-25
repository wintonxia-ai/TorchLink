import {
  PrivateFreeBusyBlockSchema,
  type PrivateFreeBusyBlock,
} from '@torchlink/core-sdk';
import type { ParsedInboundAuthResult, RawCalendarEventCandidate } from './types';

/**
 * Regex strictly detecting RFC 5545 sensitive properties WITH or WITHOUT parameters
 * (e.g., SUMMARY;LANGUAGE=zh-CN:..., ATTENDEE;CN=Dr.Wang:mailto:...)
 */
const SENSITIVE_ICAL_PROPERTY_REGEX = /^(SUMMARY|LOCATION|DESCRIPTION|ATTENDEE)(?:;[^:]*)?:/im;

/**
 * Physical Zero-Leak Sanitizer for Private Calendars (P0-6).
 * Strips all sensitive fields in memory and validates via PrivateFreeBusyBlockSchema.strict()
 * before persistence or HTTP serialization.
 */
export function sanitizePrivateFreeBusyBlocks(
  rawCandidates: RawCalendarEventCandidate[],
): PrivateFreeBusyBlock[] {
  return rawCandidates.map((raw, idx) => {
    const hasSensitiveFields =
      raw.summary !== undefined ||
      raw.title !== undefined ||
      raw.location !== undefined ||
      raw.description !== undefined ||
      (raw.attendees !== undefined && raw.attendees.length > 0);

    const strictCandidate = {
      id: raw.id || `priv_fb_${raw.date}_${idx}`,
      layer: 'private' as const,
      date: raw.date,
      startTime: raw.startTime,
      endTime: raw.endTime,
      timezone: raw.timezone || 'GMT+8',
      busyStatus: raw.busyStatus ?? 'BUSY',
      source: hasSensitiveFields ? ('stripped_on_ingest' as const) : raw.source,
    };

    return PrivateFreeBusyBlockSchema.parse(strictCandidate);
  });
}

/**
 * RFC 5545 full-compatibility CalDAV REPORT / iCalendar parser & physical stripper:
 * - Handles both CRLF (\r\n[ \t]) and LF (\n[ \t]) line unfolding
 * - Supports FREEBUSY with arbitrary parameters (e.g. FREEBUSY;X-FOO=1;FBTYPE=BUSY-TENTATIVE:...)
 * - Supports date-time/date-time AND date-time/duration (e.g. 20261223T060000Z/PT1H30M)
 * - Supports VALUE=DATE all-day events (DTSTART;VALUE=DATE:20261223 -> 00:00..23:59)
 * - Converts non-GMT+8 TZIDs (e.g. America/New_York, UTC, Asia/Tokyo) into Asia/Shanghai (GMT+8)
 * - Physically strips any SUMMARY/LOCATION/DESCRIPTION/ATTENDEE (parameterized or plain)
 */
export function parseAndStripCalDavIcsResponse(icsText: string): PrivateFreeBusyBlock[] {
  const candidates: RawCalendarEventCandidate[] = [];
  // Unfold both CRLF and LF folded lines per RFC 5545 §3.1
  const normalized = icsText
    .replace(/\r\n[ \t]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\n[ \t]/g, '');

  // 1. Parse RFC 4791 VFREEBUSY lines with arbitrary parameters
  const fbRegex = /^FREEBUSY((?:;[^:\n]+)*):([^\n]+)$/gim;
  let match: RegExpExecArray | null = fbRegex.exec(normalized);
  while (match !== null) {
    const paramsStr = match[1] || '';
    const fbTypeMatch = paramsStr.match(/;FBTYPE=([^;\n]+)/i);
    const fbType = (fbTypeMatch?.[1] || 'BUSY').toUpperCase();
    const busyStatus: 'BUSY' | 'TENTATIVE' | 'OOO' =
      fbType === 'BUSY-TENTATIVE' ? 'TENTATIVE' : fbType === 'BUSY-UNAVAILABLE' ? 'OOO' : 'BUSY';

    const segments = match[2].split(',');
    for (const seg of segments) {
      const [startRaw, endOrDurationRaw] = seg.trim().split('/');
      if (!startRaw || !endOrDurationRaw) continue;
      const startMs = parseIcalDateTimeToUtcMs(startRaw);
      if (startMs === null) continue;

      let endMs: number | null;
      if (/^[+-]?P/i.test(endOrDurationRaw)) {
        const durMs = parseIcalDurationMs(endOrDurationRaw);
        endMs = durMs !== null ? startMs + durMs : null;
      } else {
        endMs = parseIcalDateTimeToUtcMs(endOrDurationRaw);
      }
      if (endMs === null || endMs <= startMs) continue;

      const parsedStart = formatUtcMsToGmt8(startMs);
      const parsedEnd = formatUtcMsToGmt8(endMs);
      candidates.push({
        id: `fb_${parsedStart.date}_${parsedStart.time.replace(':', '')}`,
        date: parsedStart.date,
        startTime: parsedStart.time,
        endTime: parsedEnd.time,
        timezone: 'GMT+8',
        busyStatus,
        source: 'freebusy_only',
      });
    }
    match = fbRegex.exec(normalized);
  }

  // 2. Fallback: if upstream returned VEVENT blocks, physically strip all sensitive properties
  if (candidates.length === 0 && /BEGIN:VEVENT/i.test(normalized)) {
    const veventBlocks = normalized.split(/BEGIN:VEVENT/i).slice(1);
    for (let i = 0; i < veventBlocks.length; i += 1) {
      const block = veventBlocks[i].split(/END:VEVENT/i)[0] || '';
      const dtStartMatch = block.match(/^DTSTART((?:;[^:\n]+)*):([^\n]+)$/im);
      const dtEndMatch = block.match(/^DTEND((?:;[^:\n]+)*):([^\n]+)$/im);
      const durMatch = block.match(/^DURATION(?:;[^:\n]+)*:([^\n]+)$/im);

      if (!dtStartMatch) continue;
      const startParams = dtStartMatch[1] || '';
      const startVal = dtStartMatch[2].trim();
      const hasSensitive = SENSITIVE_ICAL_PROPERTY_REGEX.test(block);

      // VALUE=DATE all-day event (e.g., DTSTART;VALUE=DATE:20261223)
      if (/;VALUE=DATE\b/i.test(startParams) || /^\d{8}$/.test(startVal)) {
        const dateIso = formatCompactDate(startVal);
        if (dateIso) {
          candidates.push({
            id: `fb_allday_${dateIso}_${i}`,
            date: dateIso,
            startTime: '00:00',
            endTime: '23:59',
            timezone: 'GMT+8',
            busyStatus: 'BUSY',
            source: 'stripped_on_ingest',
            summary: hasSensitive ? '[REDACTED_ON_INGEST]' : undefined,
          });
        }
        continue;
      }

      const startTzid = extractTzid(startParams);
      const startMs = parseIcalDateTimeToUtcMs(startVal, startTzid);
      if (startMs === null) continue;

      let endMs: number | null = null;
      if (dtEndMatch) {
        const endTzid = extractTzid(dtEndMatch[1] || '');
        endMs = parseIcalDateTimeToUtcMs(dtEndMatch[2].trim(), endTzid);
      } else if (durMatch) {
        const durMs = parseIcalDurationMs(durMatch[1].trim());
        endMs = durMs !== null ? startMs + durMs : null;
      }
      if (endMs === null || endMs <= startMs) {
        endMs = startMs + 60 * 60 * 1000;
      }

      const parsedStart = formatUtcMsToGmt8(startMs);
      const parsedEnd = formatUtcMsToGmt8(endMs);
      candidates.push({
        id: `fb_stripped_${parsedStart.date}_${i}`,
        date: parsedStart.date,
        startTime: parsedStart.time,
        endTime: parsedEnd.time,
        timezone: 'GMT+8',
        busyStatus: 'BUSY',
        source: 'stripped_on_ingest',
        // Intentionally NEVER extract sensitive property values
        summary: hasSensitive ? '[REDACTED_ON_INGEST]' : undefined,
      });
    }
  }

  return sanitizePrivateFreeBusyBlocks(candidates);
}

function extractTzid(paramsStr: string): string | undefined {
  const m = paramsStr.match(/;TZID=([^;\n]+)/i);
  return m ? m[1].replace(/^"|"$/g, '').trim() : undefined;
}

function formatCompactDate(raw: string): string | null {
  const m = raw.match(/^(\d{4})(\d{2})(\d{2})$/);
  return m ? `${m[1]}-${m[2]}-${m[3]}` : null;
}

function parseIcalDurationMs(raw: string): number | null {
  const m = raw.match(/^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/i);
  if (!m) return null;
  const sign = m[1] === '-' ? -1 : 1;
  const weeks = Number(m[2] || 0);
  const days = Number(m[3] || 0);
  const hours = Number(m[4] || 0);
  const mins = Number(m[5] || 0);
  const secs = Number(m[6] || 0);
  const totalSec = (((weeks * 7 + days) * 24 + hours) * 60 + mins) * 60 + secs;
  return sign * totalSec * 1000;
}

function parseIcalDateTimeToUtcMs(raw?: string, tzid?: string): number | null {
  if (!raw) return null;
  const m = raw.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z)?$/i);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const isUtc = Boolean(m[7]);

  if (isUtc) {
    return Date.UTC(year, month - 1, day, hour, minute, second);
  }

  // If no TZID or Asia/Shanghai, interpret directly as GMT+8
  if (!tzid || tzid === 'Asia/Shanghai' || tzid === 'Asia/Chongqing' || tzid === 'GMT+8') {
    return Date.UTC(year, month - 1, day, hour, minute, second) - 8 * 60 * 60 * 1000;
  }

  // Convert arbitrary IANA TZID wall time to UTC milliseconds using Intl.DateTimeFormat
  try {
    const guessUtc = Date.UTC(year, month - 1, day, hour, minute, second);
    const offsetMs = getTimeZoneOffsetMs(tzid, new Date(guessUtc));
    return guessUtc - offsetMs;
  } catch {
    // Unknown TZID fallback to GMT+8
    return Date.UTC(year, month - 1, day, hour, minute, second) - 8 * 60 * 60 * 1000;
  }
}

function getTimeZoneOffsetMs(timeZone: string, date: Date): number {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const parts = formatter.formatToParts(date);
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
  const asUtc = Date.UTC(
    get('year'),
    get('month') - 1,
    get('day'),
    get('hour'),
    get('minute'),
    get('second'),
  );
  return asUtc - date.getTime();
}

function formatUtcMsToGmt8(utcMs: number): { date: string; time: string } {
  const gmt8 = new Date(utcMs + 8 * 60 * 60 * 1000);
  return {
    date: gmt8.toISOString().slice(0, 10),
    time: gmt8.toISOString().slice(11, 16),
  };
}

/**
 * Parses outermost inbound Authentication-Results header written ONLY by our
 * trusted Stalwart MX authserv-id. Rejects/ignores spoofed inner headers.
 */
export function parseTrustedInboundAuthResults(
  rawHeaders: Array<{ name: string; value: string }>,
  trustedAuthservId: string,
): ParsedInboundAuthResult {
  const authHeaders = rawHeaders.filter(
    (h) => h.name.toLowerCase() === 'authentication-results',
  );
  const trustedLower = trustedAuthservId.toLowerCase();

  let forgedHeaderStripped = false;
  let trustedHeaderValue: string | null = null;

  for (const header of authHeaders) {
    const trimmed = header.value.trim();
    const firstToken = trimmed.split(/[\s;]/)[0]?.toLowerCase() || '';
    if (firstToken === trustedLower && trustedHeaderValue === null) {
      trustedHeaderValue = trimmed;
    } else if (firstToken !== trustedLower) {
      forgedHeaderStripped = true;
    }
  }

  if (!trustedHeaderValue) {
    return {
      trustedAuthservId,
      spf: 'none',
      dkim: 'none',
      dmarc: 'none',
      forgedHeaderStripped,
      e1Eligible: false,
      summary: forgedHeaderStripped
        ? `检测到外部伪造 Authentication-Results 头已清洗；未找到可信入站节点（${trustedAuthservId}）签发的验签头。`
        : `未找到可信入站节点（${trustedAuthservId}）签发的 Authentication-Results 头。`,
    };
  }

  const parseMechanism = (name: 'spf' | 'dkim' | 'dmarc'): 'pass' | 'fail' | 'none' => {
    const re = new RegExp(`\\b${name}=([a-z0-9_-]+)`, 'i');
    const match = trustedHeaderValue!.match(re);
    if (!match) return 'none';
    const val = match[1].toLowerCase();
    if (val === 'pass') return 'pass';
    if (val === 'fail' || val === 'softfail' || val === 'permerror' || val === 'temperror') {
      return 'fail';
    }
    return 'none';
  };

  const spf = parseMechanism('spf');
  const dkim = parseMechanism('dkim');
  const dmarc = parseMechanism('dmarc');
  const e1Eligible = dmarc === 'pass' && (spf === 'pass' || dkim === 'pass');

  return {
    trustedAuthservId,
    spf,
    dkim,
    dmarc,
    forgedHeaderStripped,
    e1Eligible,
    summary: `由可信入站 MX（${trustedAuthservId}）验签：SPF=${spf}、DKIM=${dkim}、DMARC=${dmarc}${
      forgedHeaderStripped ? '（已清洗外部伪造认证头）' : ''
    }。仅证明发件域未冒用，不代表签约或代表权核实。`,
  };
}
