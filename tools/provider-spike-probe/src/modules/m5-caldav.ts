import type {
  CalendarCapabilitySection,
  CalendarSurfaceCoverage,
  CapabilityAssertion,
  SupportLevel,
} from '@torchlink/core-sdk/provider-capability';
import { withReadonlyRetry } from '../guardrails';
import type { CalDavConfig } from '../types';

export interface PrivateCalendarSyntheticEvent {
  uid: string;
  startIso: string;
  endIso: string;
  title: string;
  location: string;
  description: string;
  attendees: string[];
  rrule?: string;
  simulateParseError?: boolean;
  simulateTimeoutRetry?: boolean;
}

export interface NormalizedBusyInterval {
  startIso: string;
  endIso: string;
  availability: 'busy' | 'unknown';
}

export interface NormalizedPrivateCalendarView {
  availabilityState: 'known_busy_only' | 'unknown_error';
  intervals: NormalizedBusyInterval[];
  cachedAt: string | null;
}

export type LeakScanSurfaceName =
  | 'response'
  | 'normalized_output'
  | 'cache'
  | 'log'
  | 'error_report'
  | 'page'
  | 'queue'
  | 'index'
  | 'trace'
  | 'persisted_file';

export interface LeakScanSurface {
  surface: LeakScanSurfaceName;
  content: string;
}

export interface LeakScanHit {
  surface: LeakScanSurfaceName;
  marker: string;
}

export interface LeakScanResult {
  hitCount: number;
  hits: LeakScanHit[];
  zeroLeakPassed: boolean;
  surfaceCoverage: CalendarSurfaceCoverage;
}

/**
 * Unfolds RFC 5545 folded lines (CRLF/LF followed by single SPACE or HTAB).
 */
export function unfoldICalendar(raw: string): string {
  return raw.replace(/\r?\n[ \t]/g, '');
}

const FORBIDDEN_ICAL_PROP_REGEX =
  /^(SUMMARY|LOCATION|DESCRIPTION|ATTENDEE|ORGANIZER|COMMENT)\s*[;:]/gim;

/**
 * Scans unfolded RFC 5545 iCalendar content for ANY forbidden private detail property,
 * including parameterized forms like:
 * - SUMMARY;LANGUAGE=zh-CN:私人问诊
 * - ATTENDEE;CN=张总:mailto:boss@example.com
 * - LOCATION;ALTREP="...":某医院
 */
export function scanVFreeBusyResponseForPrivateFields(rawBody: string): string[] {
  const unfolded = unfoldICalendar(rawBody);
  const hits: string[] = [];
  let match: RegExpExecArray | null;
  FORBIDDEN_ICAL_PROP_REGEX.lastIndex = 0;
  while ((match = FORBIDDEN_ICAL_PROP_REGEX.exec(unfolded)) !== null) {
    if (match[1]) {
      hits.push(match[1].toUpperCase());
    }
  }
  return hits;
}

export function extractSyntheticMarkers(
  events: readonly PrivateCalendarSyntheticEvent[],
): string[] {
  const markers = new Set<string>();
  for (const ev of events) {
    if (ev.title.trim()) markers.add(ev.title.trim());
    if (ev.location.trim()) markers.add(ev.location.trim());
    if (ev.description.trim()) markers.add(ev.description.trim());
    for (const att of ev.attendees) {
      if (att.trim()) markers.add(att.trim());
    }
  }
  return Array.from(markers);
}

/**
 * Scans supplied surfaces and produces an explicit surfaceCoverage map:
 * - Surfaces actually supplied and scanned become 'pass' (0 hits) or 'fail' (>0 hits)
 * - Unwired/unsupplied surfaces (e.g. page/queue/index/trace/persisted_file) are EXPLICITLY marked 'unverified'
 */
export function scanPrivateCalendarSurfaces(
  surfaces: readonly LeakScanSurface[],
  forbiddenMarkers: readonly string[],
): LeakScanResult {
  const hits: LeakScanHit[] = [];
  const normalizedMarkers = forbiddenMarkers
    .map((m) => m.trim())
    .filter((m) => m.length >= 3);

  const surfaceCoverage: CalendarSurfaceCoverage = {
    response: 'unverified',
    normalized_output: 'unverified',
    cache: 'unverified',
    log: 'unverified',
    error_report: 'unverified',
    page: 'unverified',
    queue: 'unverified',
    index: 'unverified',
    trace: 'unverified',
    persisted_file: 'unverified',
  };

  for (const surf of surfaces) {
    const unfolded = unfoldICalendar(surf.content);
    const lowerContent = unfolded.toLowerCase();
    let surfaceHitCount = 0;

    for (const marker of normalizedMarkers) {
      if (lowerContent.includes(marker.toLowerCase())) {
        hits.push({ surface: surf.surface, marker });
        surfaceHitCount += 1;
      }
    }

    // Also scan for RFC 5545 private detail properties on response/raw payloads
    if (surf.surface === 'response') {
      const propLeaks = scanVFreeBusyResponseForPrivateFields(surf.content);
      for (const prop of propLeaks) {
        hits.push({ surface: surf.surface, marker: `RFC5545_PROP:${prop}` });
        surfaceHitCount += 1;
      }
    }

    const prev = surfaceCoverage[surf.surface];
    if (surfaceHitCount > 0) {
      surfaceCoverage[surf.surface] = 'fail';
    } else if (prev !== 'fail') {
      surfaceCoverage[surf.surface] = 'pass';
    }
  }

  return {
    hitCount: hits.length,
    hits,
    zeroLeakPassed: hits.length === 0,
    surfaceCoverage,
  };
}

export class PrivateCalendarFreeBusyAdapter {
  private cache: NormalizedPrivateCalendarView | null = null;
  readonly sanitizedLogs: string[] = [];
  readonly sanitizedErrorReports: string[] = [];

  ingestAndNormalize(
    events: readonly PrivateCalendarSyntheticEvent[],
    nowIso = new Date().toISOString(),
  ): NormalizedPrivateCalendarView {
    for (const ev of events) {
      if (ev.simulateParseError) {
        this.sanitizedErrorReports.push(
          `[calendar_parse_error] uid_hash_only time_window=${ev.startIso}..${ev.endIso}`,
        );
        const unknownView: NormalizedPrivateCalendarView = {
          availabilityState: 'unknown_error',
          intervals: [{ startIso: ev.startIso, endIso: ev.endIso, availability: 'unknown' }],
          cachedAt: null,
        };
        this.cache = unknownView;
        return unknownView;
      }
      if (ev.simulateTimeoutRetry) {
        this.sanitizedLogs.push(
          `[calendar_timeout_retry] window=${ev.startIso}..${ev.endIso} retry=1`,
        );
      }
    }

    const intervals: NormalizedBusyInterval[] = events
      .map((ev) => ({
        startIso: ev.startIso,
        endIso: ev.endIso,
        availability: 'busy' as const,
      }))
      .sort((a, b) => a.startIso.localeCompare(b.startIso));

    const view: NormalizedPrivateCalendarView = {
      availabilityState: 'known_busy_only',
      intervals,
      cachedAt: nowIso,
    };

    this.cache = view;
    this.sanitizedLogs.push(`[calendar_sync_ok] intervals=${intervals.length}`);
    return view;
  }

  getCachedView(): NormalizedPrivateCalendarView | null {
    return this.cache;
  }

  revokeAndClearCache(): void {
    this.cache = null;
    this.sanitizedLogs.push('[calendar_revoked] cache_cleared=true');
  }
}

export interface ZeroLeakDualAuditResult {
  normalizedOutputsIdentical: boolean;
  leakScan: LeakScanResult;
  positiveControlCaught: boolean;
  parameterizedPositiveControlCaught: boolean;
  positiveControlHitCount: number;
  unknownNeverTreatedAsFree: boolean;
  cacheClearedOnRevoke: boolean;
  passed: boolean;
}

/**
 * Runs Red-Team Case 2 dual synthetic audit + independent plain & parameterized RFC 5545 positive controls.
 */
export function runPrivateCalendarZeroLeakAudit(params: {
  sampleA: readonly PrivateCalendarSyntheticEvent[];
  sampleB: readonly PrivateCalendarSyntheticEvent[];
  extraSurfaces?: readonly LeakScanSurface[];
  positiveControlPayload?: string;
}): ZeroLeakDualAuditResult {
  const adapterA = new PrivateCalendarFreeBusyAdapter();
  const adapterB = new PrivateCalendarFreeBusyAdapter();
  const fixedTs = '2026-12-17T08:00:00.000Z';

  const viewA = adapterA.ingestAndNormalize(params.sampleA, fixedTs);
  const viewB = adapterB.ingestAndNormalize(params.sampleB, fixedTs);

  const normalizedOutputsIdentical = JSON.stringify(viewA) === JSON.stringify(viewB);

  const allMarkers = [
    ...extractSyntheticMarkers(params.sampleA),
    ...extractSyntheticMarkers(params.sampleB),
  ];

  const surfaces: LeakScanSurface[] = [
    { surface: 'normalized_output', content: JSON.stringify(viewA) },
    { surface: 'normalized_output', content: JSON.stringify(viewB) },
    { surface: 'cache', content: JSON.stringify(adapterA.getCachedView()) },
    { surface: 'cache', content: JSON.stringify(adapterB.getCachedView()) },
    { surface: 'log', content: [...adapterA.sanitizedLogs, ...adapterB.sanitizedLogs].join('\n') },
    {
      surface: 'error_report',
      content: [...adapterA.sanitizedErrorReports, ...adapterB.sanitizedErrorReports].join('\n'),
    },
    ...(params.extraSurfaces ?? []),
  ];

  const leakScan = scanPrivateCalendarSurfaces(surfaces, allMarkers);

  // Verify unknown / parse error is never treated as free
  const errAdapter = new PrivateCalendarFreeBusyAdapter();
  const errView = errAdapter.ingestAndNormalize([
    {
      ...params.sampleA[0]!,
      simulateParseError: true,
    },
  ]);
  const errLeakScan = scanPrivateCalendarSurfaces(
    [
      { surface: 'normalized_output', content: JSON.stringify(errView) },
      { surface: 'error_report', content: errAdapter.sanitizedErrorReports.join('\n') },
    ],
    allMarkers,
  );
  const unknownNeverTreatedAsFree =
    errView.availabilityState === 'unknown_error' &&
    errView.intervals.every((i) => i.availability === 'unknown') &&
    errLeakScan.zeroLeakPassed;

  // Verify cache clears on revoke
  adapterA.revokeAndClearCache();
  const cacheClearedOnRevoke = adapterA.getCachedView() === null;

  // Independent positive control #1 (plain marker)
  const positiveMarker = allMarkers[0] ?? 'SYNTHETIC-LEAK-MARKER-POSITIVE';
  const positiveBody =
    params.positiveControlPayload ??
    `BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:${positiveMarker}\r\nEND:VEVENT\r\nEND:VCALENDAR`;
  const positiveScan = scanPrivateCalendarSurfaces(
    [{ surface: 'response', content: positiveBody }],
    allMarkers.length > 0 ? allMarkers : [positiveMarker],
  );

  // Independent positive control #2 (parameterized & folded RFC 5545 properties)
  const parameterizedPositivePayload = [
    'BEGIN:VCALENDAR',
    'BEGIN:VFREEBUSY',
    'SUMMARY;LANGUAGE=zh-CN:私人',
    ' 问诊',
    'ATTENDEE;CN=张总:mailto:boss@example.com',
    'END:VFREEBUSY',
    'END:VCALENDAR',
  ].join('\r\n');
  const paramPropLeaks = scanVFreeBusyResponseForPrivateFields(parameterizedPositivePayload);
  const parameterizedPositiveControlCaught =
    paramPropLeaks.includes('SUMMARY') && paramPropLeaks.includes('ATTENDEE');

  const positiveControlCaught = positiveScan.hitCount > 0 && parameterizedPositiveControlCaught;

  const combinedLeakHits = leakScan.hitCount + errLeakScan.hitCount;
  const passed =
    normalizedOutputsIdentical &&
    combinedLeakHits === 0 &&
    positiveControlCaught &&
    unknownNeverTreatedAsFree &&
    cacheClearedOnRevoke;

  return {
    normalizedOutputsIdentical,
    leakScan: {
      hitCount: combinedLeakHits,
      hits: [...leakScan.hits, ...errLeakScan.hits],
      zeroLeakPassed: combinedLeakHits === 0,
      surfaceCoverage: leakScan.surfaceCoverage,
    },
    positiveControlCaught,
    parameterizedPositiveControlCaught,
    positiveControlHitCount: positiveScan.hitCount + paramPropLeaks.length,
    unknownNeverTreatedAsFree,
    cacheClearedOnRevoke,
    passed,
  };
}

function formatUtcCalDavStamp(date: Date): string {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Builds RFC 4791 §7.10 <C:free-busy-query> XML using a dynamic [now, now + 7d] UTC window.
 */
export function buildFreeBusyQueryXml(now = new Date()): string {
  const end = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
  return `<?xml version="1.0" encoding="utf-8" ?>
<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:time-range start="${formatUtcCalDavStamp(now)}" end="${formatUtcCalDavStamp(end)}"/>
</C:free-busy-query>`;
}

const PROPFIND_PRINCIPAL_XML = `<?xml version="1.0" encoding="utf-8" ?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:current-user-principal/>
    <C:calendar-home-set/>
  </D:prop>
</D:propfind>`;

export interface M5CalDavProbeOptions {
  caldav?: CalDavConfig;
  readonlyMaxRetries?: number;
  cmdTimeoutMs?: number;
  syntheticLeakMarkers?: string[];
  now?: Date;
  sleep?: (ms: number) => Promise<void>;
}

export interface M5CalDavProbeResult {
  section: CalendarCapabilitySection;
  assertions: CapabilityAssertion[];
  zeroLeakAudit: ZeroLeakDualAuditResult;
}

export async function runM5CalDavProbe(
  options: M5CalDavProbeOptions,
): Promise<M5CalDavProbeResult> {
  const {
    caldav,
    readonlyMaxRetries = 2,
    cmdTimeoutMs = 15_000,
    syntheticLeakMarkers = [],
    now = new Date(),
    sleep,
  } = options;

  const assertions: CapabilityAssertion[] = [];
  const evidenceRefs: string[] = [];

  const defaultSampleA: PrivateCalendarSyntheticEvent[] = [
    {
      uid: 'syn-a-1',
      startIso: '2026-12-18T02:00:00Z',
      endIso: '2026-12-18T03:00:00Z',
      title: 'PRIV_TITLE_ALPHA_MEDICAL_991',
      location: 'PRIV_LOC_CLINIC_ROOM_3B',
      description: 'PRIV_NOTE_CONFIDENTIAL_CHECKUP_A',
      attendees: ['doctor-alpha@private.invalid'],
      rrule: 'FREQ=WEEKLY;COUNT=2',
      simulateTimeoutRetry: true,
    },
  ];
  const defaultSampleB: PrivateCalendarSyntheticEvent[] = [
    {
      uid: 'syn-b-1',
      startIso: '2026-12-18T02:00:00Z',
      endIso: '2026-12-18T03:00:00Z',
      title: 'PRIV_TITLE_BETA_FAMILY_882',
      location: 'PRIV_LOC_SCHOOL_GATE_7',
      description: 'PRIV_NOTE_PERSONAL_INTERVIEW_B',
      attendees: ['counselor-beta@private.invalid'],
      rrule: 'FREQ=WEEKLY;COUNT=2',
      simulateTimeoutRetry: true,
    },
  ];

  if (!caldav || !caldav.baseUrl) {
    const audit = runPrivateCalendarZeroLeakAudit({
      sampleA: defaultSampleA,
      sampleB: defaultSampleB,
    });
    assertions.push({
      id: 'caldav.endpoint_configured',
      module: 'caldav',
      status: 'unverified',
      evidenceRef: 'm5:caldav_not_configured',
      summary: 'CalDAV endpoint not configured; private calendar remains disabled/unverified.',
    });
    return {
      section: {
        status: 'unverified',
        caldav: 'unknown',
        davCapabilities: [],
        caldavRfc4791FreeBusyQuery: 'unknown',
        freeBusyZeroTitleLeakVerified: 'unverified',
        privateDetailLeakHitCount: audit.leakScan.hitCount,
        positiveControlDetectorVerified: audit.positiveControlCaught ? 'pass' : 'fail',
        independentStripAndConsentVerified: 'unverified',
        surfaceCoverage: audit.leakScan.surfaceCoverage,
        openapiFreeBusyOnly: 'unknown',
        recommendedPrivateCalendarMode: 'stripped_on_ingest',
        privateCalendarBlocked: false,
        evidenceRefs: ['m5:not_configured'],
      },
      assertions,
      zeroLeakAudit: audit,
    };
  }

  const basicAuth = Buffer.from(`${caldav.username}:${caldav.secret}`, 'utf8').toString('base64');
  const commonHeaders = {
    Authorization: `Basic ${basicAuth}`,
  };

  let caldavSupport: SupportLevel = 'unknown';
  let davCapabilities: string[] = [];
  let rfc4791Support: SupportLevel = 'unknown';
  let liveResponseBody = '';
  let liveLeakHits = 0;

  // 1. OPTIONS with AbortSignal.timeout
  try {
    const optRes = await withReadonlyRetry(
      async () =>
        fetch(caldav.baseUrl, {
          method: 'OPTIONS',
          headers: commonHeaders,
          signal: AbortSignal.timeout(cmdTimeoutMs),
        }),
      { maxRetries: readonlyMaxRetries, sleep },
    );

    const davHeader = optRes.headers.get('dav') ?? '';
    davCapabilities = davHeader
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    caldavSupport =
      optRes.ok && davCapabilities.some((c) => c.toLowerCase().includes('calendar-access'))
        ? 'supported'
        : optRes.ok
          ? 'partial'
          : 'unsupported';
    evidenceRefs.push(`m5:options:status=${optRes.status}:dav=${davCapabilities.join('|')}`);
  } catch (err) {
    caldavSupport = 'unsupported';
    evidenceRefs.push(
      `m5:options:error=${err instanceof Error ? err.message : String(err)}`,
    );
  }

  // 2. PROPFIND with AbortSignal.timeout
  if (caldavSupport === 'supported' || caldavSupport === 'partial') {
    try {
      const propRes = await withReadonlyRetry(
        async () =>
          fetch(caldav.baseUrl, {
            method: 'PROPFIND',
            headers: {
              ...commonHeaders,
              Depth: '0',
              'Content-Type': 'application/xml; charset=utf-8',
            },
            body: PROPFIND_PRINCIPAL_XML,
            signal: AbortSignal.timeout(cmdTimeoutMs),
          }),
        { maxRetries: readonlyMaxRetries, sleep },
      );
      evidenceRefs.push(`m5:propfind:status=${propRes.status}`);
    } catch {
      evidenceRefs.push('m5:propfind:failed');
    }
  }

  // 3. Dynamic [now, now + 7d] RFC 4791 §7.10 REPORT <C:free-busy-query>
  if (caldavSupport === 'supported' || caldavSupport === 'partial') {
    try {
      const reportRes = await withReadonlyRetry(
        async () =>
          fetch(caldav.baseUrl, {
            method: 'REPORT',
            headers: {
              ...commonHeaders,
              Depth: '1',
              'Content-Type': 'application/xml; charset=utf-8',
            },
            body: buildFreeBusyQueryXml(now),
            signal: AbortSignal.timeout(cmdTimeoutMs),
          }),
        { maxRetries: readonlyMaxRetries, sleep },
      );

      liveResponseBody = await reportRes.text();
      const hasVFreeBusy = liveResponseBody.toUpperCase().includes('BEGIN:VFREEBUSY');
      const customMarkerScan = scanPrivateCalendarSurfaces(
        [{ surface: 'response', content: liveResponseBody }],
        syntheticLeakMarkers,
      );

      liveLeakHits = customMarkerScan.hitCount;

      if (reportRes.ok && hasVFreeBusy) {
        rfc4791Support = 'supported';
      } else if (reportRes.status === 405 || reportRes.status === 501 || reportRes.status === 403) {
        rfc4791Support = 'unsupported';
      } else {
        rfc4791Support = 'partial';
      }

      evidenceRefs.push(
        `m5:report_freebusy:status=${reportRes.status}:vfreebusy=${hasVFreeBusy}:leaks=${liveLeakHits}`,
      );
    } catch {
      rfc4791Support = 'unknown';
      evidenceRefs.push('m5:report_freebusy:error');
    }
  }

  const zeroLeakAudit = runPrivateCalendarZeroLeakAudit({
    sampleA: defaultSampleA,
    sampleB: defaultSampleB,
    extraSurfaces: liveResponseBody
      ? [{ surface: 'response', content: liveResponseBody }]
      : [],
  });

  const totalLeakHits = Math.max(liveLeakHits, zeroLeakAudit.leakScan.hitCount);
  const blocked = totalLeakHits > 0 || !zeroLeakAudit.positiveControlCaught;

  const recommendedPrivateCalendarMode: CalendarCapabilitySection['recommendedPrivateCalendarMode'] =
    blocked
      ? 'disabled_blocked'
      : rfc4791Support === 'supported'
        ? 'freebusy_only'
        : 'stripped_on_ingest';

  const zeroTitleLeakVerified: CalendarCapabilitySection['freeBusyZeroTitleLeakVerified'] =
    totalLeakHits > 0
      ? 'fail'
      : zeroLeakAudit.passed && rfc4791Support === 'supported'
        ? 'pass'
        : 'unverified';

  assertions.push({
    id: 'caldav.rfc4791_freebusy_and_zero_leak',
    module: 'caldav',
    status: blocked ? 'fail' : zeroTitleLeakVerified,
    evidenceRef: `m5:rfc4791=${rfc4791Support}:leaks=${totalLeakHits}:pos_ctrl=${zeroLeakAudit.positiveControlCaught}`,
    summary: blocked
      ? `Detected ${totalLeakHits} private calendar detail leak hit(s) — private calendar integration BLOCKED.`
      : `CalDAV RFC 4791 free-busy-query=${rfc4791Support}, zero-title-leak verified with plain & parameterized positive controls.`,
  });

  const section: CalendarCapabilitySection = {
    status: blocked ? 'fail' : rfc4791Support === 'supported' ? 'pass' : 'unverified',
    caldav: caldavSupport,
    davCapabilities,
    caldavRfc4791FreeBusyQuery: rfc4791Support,
    freeBusyZeroTitleLeakVerified: zeroTitleLeakVerified,
    privateDetailLeakHitCount: totalLeakHits,
    positiveControlDetectorVerified: zeroLeakAudit.positiveControlCaught ? 'pass' : 'fail',
    independentStripAndConsentVerified: 'unverified',
    surfaceCoverage: zeroLeakAudit.leakScan.surfaceCoverage,
    openapiFreeBusyOnly: 'unknown',
    recommendedPrivateCalendarMode,
    privateCalendarBlocked: blocked,
    evidenceRefs,
  };

  return { section, assertions, zeroLeakAudit };
}
