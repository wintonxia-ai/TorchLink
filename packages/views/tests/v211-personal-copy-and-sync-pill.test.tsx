import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { MailboxSyncHealth, SessionUser } from '@torchlink/core-sdk';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { StandaloneShellApp } from '../../../apps/standalone-shell/src/App';
import {
  SyncHealthPopover,
  UNPROVISIONED_MAILBOX_FULL_GUIDE,
  UNPROVISIONED_MAILBOX_SHORT_LABEL,
} from '../src/components/SyncHealthPopover';

function createUnprovisionedSyncHealth(mailboxAddress: string): MailboxSyncHealth {
  return {
    mailboxId: 'mbx_unprovisioned',
    mailboxAddress,
    overallState: 'error',
    summaryText: '当前登录邮箱尚未开通企业邮局，未同步收发目录（可切换协作 Bot 使用）',
    lastSyncedAt: '12:00',
    directories: [
      {
        directory: 'INBOX',
        label: '收件箱 (INBOX)',
        state: 'error',
        lastSyncedAt: '12:00',
        uidvalidity: 0,
        detail: `当前登录邮箱（${mailboxAddress}）尚未开通企业邮局身份，已 fail-closed 隔离默认账号水位`,
      },
    ],
  };
}

class UnprovisionedHostMockAdapter extends MockDataAdapter {
  private readonly sessionOverride: Partial<SessionUser>;
  private readonly syncOverride: MailboxSyncHealth;

  constructor(sessionOverride: Partial<SessionUser>, syncOverride: MailboxSyncHealth) {
    super('normal_daily');
    this.sessionOverride = sessionOverride;
    this.syncOverride = syncOverride;
  }

  override async getSessionMe(): Promise<SessionUser> {
    const base = await super.getSessionMe();
    return { ...base, ...this.sessionOverride };
  }

  override async getMailboxSyncHealth(): Promise<MailboxSyncHealth> {
    return this.syncOverride;
  }
}

describe('V2.11 个人主邮箱文案统一与 1280×720 窄中栏未开通状态胶囊防截断', () => {
  it('MailApp 左侧视角下拉项使用「个人主邮箱 · 本人」且全页面零「人类主邮箱」残留，窄中栏胶囊显示短标签「邮箱未开通」并可在 Popover 展开完整说明', async () => {
    const user = userEvent.setup();
    const uuid = 'd06b0001-45d2-4734-bfc1-b01a1423193d';
    const adapter = new UnprovisionedHostMockAdapter(
      {
        userId: uuid,
        principal_id: uuid,
        name: uuid,
        mailboxId: `mbx_${uuid}`,
        mailboxAddress: `${uuid}@company.example`,
      },
      createUnprovisionedSyncHealth(`${uuid}@company.example`),
    );

    render(<StandaloneShellApp adapter={adapter} />);

    const scopeSelect = await screen.findByTestId('mail-bot-filter-select');
    const humanOption = scopeSelect.querySelector('option[value="human"]');
    expect(humanOption).not.toBeNull();
    expect(humanOption?.textContent).toBe('个人主邮箱 · 本人');
    expect(document.body.textContent).not.toContain('人类主邮箱');

    // Compact unprovisioned pill in narrow middle pane shows short non-truncating label
    const trigger = await screen.findByTestId('sync-health-trigger');
    expect(trigger.textContent).toBe(UNPROVISIONED_MAILBOX_SHORT_LABEL);
    expect(trigger.textContent).not.toContain('当前登录邮箱尚');
    expect(trigger.className).toContain('whitespace-nowrap');
    expect(trigger.className).not.toContain('max-w-[132px]');
    expect(trigger.getAttribute('title')).toBe(UNPROVISIONED_MAILBOX_FULL_GUIDE);
    expect(trigger.getAttribute('aria-label')).toContain(UNPROVISIONED_MAILBOX_FULL_GUIDE);

    // Clicking trigger opens Popover with full guidance text preserved
    await user.click(trigger);
    const guide = await screen.findByTestId('sync-health-unprovisioned-guide');
    expect(guide.textContent).toBe(UNPROVISIONED_MAILBOX_FULL_GUIDE);
    const popoverRoot = guide.closest('[data-torchling-theme="v3"]') as HTMLElement;
    expect(popoverRoot).not.toBeNull();
    expect(within(popoverRoot).getByText(`${uuid}@company.example`)).toBeInTheDocument();
  });

  it('当主邮箱正确识别为 qa-lead@company.example 时，左侧视角下拉项展示「个人主邮箱 · qa-lead」', async () => {
    const adapter = new UnprovisionedHostMockAdapter(
      {
        userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        name: '甲',
        mailboxId: 'mbx_qa_lead',
        mailboxAddress: 'qa-lead@company.example',
      },
      {
        mailboxId: 'mbx_qa_lead',
        mailboxAddress: 'qa-lead@company.example',
        overallState: 'synced',
        summaryText: '已同步 · 12:00',
        lastSyncedAt: '12:00',
        directories: [
          {
            directory: 'INBOX',
            label: '收件箱 (INBOX)',
            state: 'synced',
            lastSyncedAt: '12:00',
            uidvalidity: 17345001,
            lagMinutes: 0,
            detail: 'JMAP Mailbox/get 状态已同步',
          },
        ],
      },
    );

    render(<StandaloneShellApp adapter={adapter} />);

    const scopeSelect = await screen.findByTestId('mail-bot-filter-select');
    const humanOption = scopeSelect.querySelector('option[value="human"]');
    expect(humanOption?.textContent).toBe('个人主邮箱 · qa-lead');
  });

  it('SyncHealthPopover 在暗色与亮色主题下均保持短标签不截断且 Popover 完整携带引导文案与主题属性', async () => {
    const user = userEvent.setup();
    render(
      <SyncHealthPopover
        syncHealth={createUnprovisionedSyncHealth('alice@acme.example')}
        compact
        theme="dark"
      />,
    );

    const trigger = screen.getByTestId('sync-health-trigger');
    expect(trigger.textContent).toBe('邮箱未开通');
    expect(trigger.className).toContain('whitespace-nowrap');

    await user.click(trigger);
    await waitFor(() => {
      expect(screen.getByTestId('sync-health-unprovisioned-guide')).toHaveTextContent(
        UNPROVISIONED_MAILBOX_FULL_GUIDE,
      );
    });
    // [P1-1] Verify Popover.Content panel is a STRICT descendant of `.torchlink-mount-root`
    // (required for Tailwind `important: '.torchlink-mount-root'` descendant selectors)
    // and [P2-1] uses inline boxShadow var(--shadow-popover) instead of Tailwind shadow-[var(...)]
    const panel = screen.getByTestId('sync-health-popover-panel');
    expect(panel.className).toContain('w-80');
    expect(panel.className).toContain('p-4');
    expect(panel.className).toContain('bg-[var(--popover)]');
    expect(panel.className).not.toContain('shadow-[var(--shadow-popover)]');
    expect(panel.style.boxShadow).toBe('var(--shadow-popover)');
    expect(panel.classList.contains('torchlink-mount-root')).toBe(false);
    const strictMountAncestor = panel.parentElement?.closest('.torchlink-mount-root');
    expect(strictMountAncestor).not.toBeNull();
    expect(strictMountAncestor).not.toBe(panel);
    expect(strictMountAncestor?.getAttribute('data-torchling-theme')).toBe('v3');
    expect(strictMountAncestor?.getAttribute('data-theme')).toBe('dark');
  });

  it('静态源码防回归：packages/views/src 与 packages/torchling-mount/src 零残留「人类主邮箱」', () => {
    const roots = [
      path.resolve(__dirname, '../src'),
      path.resolve(__dirname, '../../torchling-mount/src'),
    ];
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (/\.(ts|tsx)$/.test(entry.name)) {
          const content = fs.readFileSync(full, 'utf8');
          if (content.includes('人类主邮箱') || content.includes('人类工作日程')) {
            hits.push(full);
          }
        }
      }
    };
    for (const root of roots) walk(root);
    expect(hits).toEqual([]);
  });
});
