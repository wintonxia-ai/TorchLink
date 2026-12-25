import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SendBudgetGuard } from '../src/guardrails';
import { SendSubmissionLedger } from '../src/modules/m3-smtp';
import { parseDsnBounce } from '../src/protocols/rfc5322';
import { MinimalSmtpClient } from '../src/protocols/smtp-client';
import { LocalProtocolHarness } from './local-protocol-harness';

describe('Red-Team Case 4: Disk-Persistent In-Flight Unknown & DSN Receipts', () => {
  const harnesses: LocalProtocolHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()!.stop();
    }
  });

  it('[R2-P1-2] persists lock atomically to real disk file and proves 0 duplicate submits after abrupt interruption & brand-new process reload', async () => {
    const harness = new LocalProtocolHarness({ smtpDropConnectionAfterDataEnd: true });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'pass-a');
    harness.addAccount('spike-b@test.example', 'pass-b');
    await harness.start();

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-rt4-ledger-'));
    const ledgerPath = path.join(tmpDir, 'send-ledger.json');

    try {
      let nowMs = 0;
      const guard = new SendBudgetGuard({
        allowedRecipients: ['spike-b@test.example'],
        maxSendCount: 5,
        minIntervalMs: 3000,
        now: () => nowMs,
        sleep: async (ms) => {
          nowMs += ms;
        },
      });

      const ledger1 = new SendSubmissionLedger({ filePath: ledgerPath });
      let wireCalls = 0;

      const executeWireSend = async () => {
        wireCalls += 1;
        const smtp = new MinimalSmtpClient({
          host: '127.0.0.1',
          port: harness.smtpPort,
          tls: false,
        });
        await smtp.connect();
        await smtp.ehlo('test.example');
        await smtp.authPlain('spike-a@test.example', 'pass-a');
        const res = await smtp.sendMessage(
          guard,
          { from: 'spike-a@test.example', to: ['spike-b@test.example'] },
          'From: <spike-a@test.example>\r\nTo: <spike-b@test.example>\r\nSubject: RT4Disk\r\n\r\nHi',
        );
        smtp.destroy();
        return res;
      };

      // Concurrent double-click on instance 1
      const [first, second] = await Promise.all([
        ledger1.submitOnce('act-rt4-disk-001', ['spike-b@test.example'], executeWireSend),
        ledger1.submitOnce('act-rt4-disk-001', ['spike-b@test.example'], executeWireSend),
      ]);

      expect(first.executed).toBe(true);
      expect(second.executed).toBe(false);
      expect(first.record.overallStatus).toBe('in_flight_unknown');
      expect(first.record.honestUiLabel).toBe('正在核对，请勿重发');
      expect(fs.existsSync(ledgerPath)).toBe(true);

      // Brand-new ledger instance reloaded directly from disk file (simulates process crash + restart)
      const reloadedLedger = SendSubmissionLedger.loadFromFile(ledgerPath);
      const afterRestart = await reloadedLedger.submitOnce(
        'act-rt4-disk-001',
        ['spike-b@test.example'],
        executeWireSend,
      );

      expect(afterRestart.executed).toBe(false);
      expect(afterRestart.record.overallStatus).toBe('in_flight_unknown');
      expect(afterRestart.record.honestUiLabel).toBe('正在核对，请勿重发');
      expect(wireCalls).toBe(1);
      expect(harness.smtpDataReceivedCount).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('marks explicit final 250 as "邮件服务已受理" without assuming delivery, reconciles late RFC 3464 bounce per recipient, and never infers read', async () => {
    const harness = new LocalProtocolHarness({
      smtpSupportDsn: false,
      smtpPartialRejectRecipient: 'bad@test.example',
    });
    harnesses.push(harness);
    harness.addAccount('spike-a@test.example', 'pass-a');
    harness.addAccount('good1@test.example', 'pass-g1');
    harness.addAccount('good2@test.example', 'pass-g2');
    await harness.start();

    let nowMs = 0;
    const guard = new SendBudgetGuard({
      allowedRecipients: ['good1@test.example', 'good2@test.example', 'bad@test.example'],
      maxSendCount: 5,
      minIntervalMs: 3000,
      now: () => nowMs,
      sleep: async (ms) => {
        nowMs += ms;
      },
    });

    const ledger = new SendSubmissionLedger();

    const partialRes = await ledger.submitOnce(
      'act-rt4-partial',
      ['good1@test.example', 'good2@test.example', 'bad@test.example'],
      async () => {
        const smtp = new MinimalSmtpClient({
          host: '127.0.0.1',
          port: harness.smtpPort,
          tls: false,
        });
        await smtp.connect();
        await smtp.ehlo('test.example');
        await smtp.authPlain('spike-a@test.example', 'pass-a');
        const res = await smtp.sendMessage(
          guard,
          {
            from: 'spike-a@test.example',
            to: ['good1@test.example', 'good2@test.example', 'bad@test.example'],
          },
          'From: <spike-a@test.example>\r\nTo: <good1@test.example>\r\nSubject: Partial\r\n\r\nOk',
        );
        await smtp.quit();
        return res;
      },
    );

    expect(partialRes.record.overallStatus).toBe('partial_failure');
    expect(partialRes.record.recipients['bad@test.example']?.status).toBe('rejected');
    expect(partialRes.record.recipients['good1@test.example']?.uiLabel).toBe('已受理，送达未知');
    expect(partialRes.record.recipients['good1@test.example']?.deliveryConfirmed).toBe(false);

    const lateDsnRaw = [
      'Content-Type: multipart/report; report-type=delivery-status; boundary="b"',
      '',
      '--b',
      'Content-Type: message/delivery-status',
      '',
      'Reporting-MTA: dns; mx.remote.example',
      '',
      'Final-Recipient: rfc822; good2@test.example',
      'Action: failed',
      'Status: 5.2.2',
      'Diagnostic-Code: smtp; 552 Mailbox full',
      '',
      'Final-Recipient: rfc822; good1@test.example',
      'Action: delivered',
      'Status: 2.0.0',
      '--b--',
    ].join('\r\n');

    const parsedDsn = parseDsnBounce(lateDsnRaw);
    const updated = ledger.applyDsnBounce('act-rt4-partial', parsedDsn);
    expect(updated.recipients['good2@test.example']?.status).toBe('bounced_failed');
    expect(updated.recipients['good1@test.example']?.deliveryConfirmed).toBe(true);
    expect(updated.recipients['good1@test.example']?.readConfirmed).toBe(false);
  });
});
