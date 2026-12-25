import { afterEach, describe, expect, it } from 'vitest';
import {
  buildFreeBusyQueryXml,
  extractSyntheticMarkers,
  runM5CalDavProbe,
  runPrivateCalendarZeroLeakAudit,
  scanPrivateCalendarSurfaces,
  scanVFreeBusyResponseForPrivateFields,
  type PrivateCalendarSyntheticEvent,
} from '../src/modules/m5-caldav';
import { LocalProtocolHarness } from './local-protocol-harness';

describe('Red-Team Case 2: Private Calendar Zero-Title Leak, Parameterized RFC 5545 & Dynamic Time Window', () => {
  const harnesses: LocalProtocolHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()!.stop();
    }
  });

  it('produces 100% identical normalized outputs across two distinct synthetic detail sets, passes plain + parameterized positive controls, and marks unwired surfaces unverified', () => {
    const sampleA: PrivateCalendarSyntheticEvent[] = [
      {
        uid: 'priv-a-1',
        startIso: '2026-12-18T02:00:00Z',
        endIso: '2026-12-18T03:00:00Z',
        title: 'SYN_ALPHA_CARDIOLOGY_APPOINTMENT_101',
        location: 'SYN_ALPHA_HOSPITAL_WING_4',
        description: 'SYN_ALPHA_CONFIDENTIAL_LAB_REVIEW',
        attendees: ['dr-smith-alpha@clinic.invalid'],
        rrule: 'FREQ=WEEKLY;COUNT=3',
        simulateTimeoutRetry: true,
      },
    ];

    const sampleB: PrivateCalendarSyntheticEvent[] = [
      {
        uid: 'priv-b-1',
        startIso: '2026-12-18T02:00:00Z',
        endIso: '2026-12-18T03:00:00Z',
        title: 'SYN_BETA_LAWYER_CONSULTATION_201',
        location: 'SYN_BETA_TOWER_FLOOR_19',
        description: 'SYN_BETA_FAMILY_TRUST_DRAFTING',
        attendees: ['counsel-beta@lawfirm.invalid'],
        rrule: 'FREQ=WEEKLY;COUNT=3',
        simulateTimeoutRetry: true,
      },
    ];

    const audit = runPrivateCalendarZeroLeakAudit({ sampleA, sampleB });

    expect(audit.normalizedOutputsIdentical).toBe(true);
    expect(audit.leakScan.hitCount).toBe(0);
    expect(audit.leakScan.zeroLeakPassed).toBe(true);
    expect(audit.positiveControlCaught).toBe(true);
    expect(audit.parameterizedPositiveControlCaught).toBe(true);
    expect(audit.unknownNeverTreatedAsFree).toBe(true);
    expect(audit.cacheClearedOnRevoke).toBe(true);
    expect(audit.passed).toBe(true);

    // Explicitly verifies scanned surfaces are 'pass' and unwired surfaces are 'unverified' (NEVER assumed pass!)
    expect(audit.leakScan.surfaceCoverage.normalized_output).toBe('pass');
    expect(audit.leakScan.surfaceCoverage.cache).toBe('pass');
    expect(audit.leakScan.surfaceCoverage.log).toBe('pass');
    expect(audit.leakScan.surfaceCoverage.error_report).toBe('pass');
    expect(audit.leakScan.surfaceCoverage.page).toBe('unverified');
    expect(audit.leakScan.surfaceCoverage.queue).toBe('unverified');
    expect(audit.leakScan.surfaceCoverage.index).toBe('unverified');
    expect(audit.leakScan.surfaceCoverage.trace).toBe('unverified');
    expect(audit.leakScan.surfaceCoverage.persisted_file).toBe('unverified');

    const markers = extractSyntheticMarkers(sampleA);
    const positiveLeak = scanPrivateCalendarSurfaces(
      [{ surface: 'log', content: 'debug: SYN_ALPHA_CARDIOLOGY_APPOINTMENT_101' }],
      markers,
    );
    expect(positiveLeak.zeroLeakPassed).toBe(false);
    expect(positiveLeak.hitCount).toBe(1);
  });

  it('[R2-P1-1] catches parameterized & folded RFC 5545 private fields (SUMMARY;LANGUAGE=zh-CN, ATTENDEE;CN=张总)', () => {
    const foldedParameterized = [
      'BEGIN:VCALENDAR',
      'BEGIN:VFREEBUSY',
      'SUMMARY;LANGUAGE=zh-CN:私人',
      ' 问诊预约',
      'ATTENDEE;CN=张总:mailto:boss@example.com',
      'ORGANIZER;CN=李助理:mailto:asst@example.com',
      'COMMENT;LANGUAGE=zh-CN:内部备注',
      'END:VFREEBUSY',
      'END:VCALENDAR',
    ].join('\r\n');

    const props = scanVFreeBusyResponseForPrivateFields(foldedParameterized);
    expect(props).toEqual(expect.arrayContaining(['SUMMARY', 'ATTENDEE', 'ORGANIZER', 'COMMENT']));
  });

  it('[E2-P1-2] builds dynamic [now, now+7d] UTC free-busy-query time-range XML', () => {
    const fixed = new Date('2027-03-01T12:00:00.000Z');
    const xml = buildFreeBusyQueryXml(fixed);
    expect(xml).toContain('start="20270301T120000Z"');
    expect(xml).toContain('end="20270308T120000Z"');
  });

  it('immediately fails and blocks private calendar integration when live CalDAV response leaks even 1 title field', async () => {
    const harness = new LocalProtocolHarness({
      caldavSupportFreeBusy: true,
      caldavLeakTitle: 'SECRET_PRIVATE_MEDICAL_DIAGNOSIS_999',
    });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'pass-a');
    await harness.start();

    const m5 = await runM5CalDavProbe({
      caldav: {
        baseUrl: `http://127.0.0.1:${harness.caldavPort}/dav/spike-a`,
        username: 'spike-a@test.example',
        secret: 'pass-a',
      },
      syntheticLeakMarkers: ['SECRET_PRIVATE_MEDICAL_DIAGNOSIS_999'],
    });

    expect(m5.section.privateDetailLeakHitCount).toBeGreaterThanOrEqual(1);
    expect(m5.section.status).toBe('fail');
    expect(m5.section.freeBusyZeroTitleLeakVerified).toBe('fail');
    expect(m5.section.privateCalendarBlocked).toBe(true);
    expect(m5.section.recommendedPrivateCalendarMode).toBe('disabled_blocked');
  });
});
