import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { MailThread } from '@torchlink/core-sdk';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

function createInboundThread(overrides?: Partial<MailThread>): MailThread {
  return {
    id: 'm_v23_inbound_new',
    folder: 'inbox',
    unread: true,
    pending: true,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: '远景储能 · 商务部',
    fromEmail: 'bid@envision.example',
    participants: ['bid@envision.example', 'procurement@bot.acme.example'],
    timeLabel: '16:58',
    subject: 'V2.3 外部新回信：500kW 变流器最终含税报价',
    snippet: '已根据贵司技术澄清更新报价，请查收最新回信。',
    verificationLevel: 'E1',
    verifyLabel: '域认证通过 · 代表权未核实',
    botHandling: false,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [
      {
        id: 'msg_v23_new_1',
        outgoing: false,
        senderDisplay: '远景储能 · 商务部',
        senderEmail: 'bid@envision.example',
        timeLabel: '16:58',
        sentAtIso: '2026-12-18T16:58:00.000Z',
        bodyText: '已根据贵司技术澄清更新报价，请查收最新回信。',
        attachments: [],
      },
    ],
    securityDetails: {
      atSendTime: '收信时：SPF/DKIM/DMARC 域认证通过。',
      currentStatus: '当前：外部来信已安全投递至收件箱。',
      coverageGap: '覆盖缺口：对方内部转发与电话沟通未收录。',
      inboundDomainCheck: {
        level: 'E1',
        spf: 'pass',
        dkim: 'pass',
        dmarc: 'pass',
        summary: '域认证通过。',
      },
    },
    ...overrides,
  };
}

describe('TorchLink V2.3 收件箱「刷新收信」按钮与 25 秒静默轮询（不打断写信态）', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('点击「刷新收信」重新拉取邮件列表与当前选中会话详情，同时保留当前选中会话与筛选条件', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');

    let extraThreads: MailThread[] = [];
    const origListMailThreads = adapter.listMailThreads.bind(adapter);
    const origGetMailThread = adapter.getMailThread.bind(adapter);

    const listSpy = vi
      .spyOn(adapter, 'listMailThreads')
      .mockImplementation(async (params) => {
        const base = await origListMailThreads(params);
        if (!params?.folder || params.folder === 'inbox') {
          return [...extraThreads, ...base];
        }
        return base;
      });

    const getDetailSpy = vi
      .spyOn(adapter, 'getMailThread')
      .mockImplementation(async (id) => origGetMailThread(id));

    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    const refreshBtn = await screen.findByTestId('mail-refresh-btn');
    expect(refreshBtn).toHaveTextContent('刷新收信');

    // Select the second thread in inbox before refreshing to verify selection is preserved
    const secondSubject = await screen.findByText(/北辰能源/);
    await user.click(secondSubject);
    const readingPane = screen.getByLabelText('邮件阅读区');
    await waitFor(() => {
      expect(within(readingPane).getByText(/北辰能源/)).toBeInTheDocument();
    });

    // Inject a brand-new external inbound reply and click manual refresh
    extraThreads = [createInboundThread()];
    const callsBefore = listSpy.mock.calls.length;
    await user.click(refreshBtn);

    await waitFor(() => {
      expect(listSpy.mock.calls.length).toBeGreaterThan(callsBefore);
      expect(
        screen.getByText('V2.3 外部新回信：500kW 变流器最终含税报价'),
      ).toBeInTheDocument();
    });

    // Active thread detail was refreshed AND selected thread stayed on the user's chosen thread
    expect(getDetailSpy).toHaveBeenCalled();
    expect(within(readingPane).getByText(/北辰能源/)).toBeInTheDocument();
  });

  it('25 秒静默后台轮询自动拉取新来信，且打开写信弹窗时暂停轮询不打断草稿输入，卸载时清理定时器', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const adapter = new MockDataAdapter('normal_daily');
    let polledNewThread = false;

    const origListMailThreads = adapter.listMailThreads.bind(adapter);
    const listSpy = vi
      .spyOn(adapter, 'listMailThreads')
      .mockImplementation(async (params) => {
        const base = await origListMailThreads(params);
        if (polledNewThread && (!params?.folder || params.folder === 'inbox')) {
          return [
            createInboundThread({
              id: 'm_v23_polled',
              subject: '后台静默轮询自动浮现的外部回信',
            }),
            ...base,
          ];
        }
        return base;
      });

    const { unmount } = render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);
    await screen.findByTestId('mail-refresh-btn');

    // 1. Open ComposeDialog -> start typing draft -> wait for 600ms draft auto-save debounce to settle
    const composeBtn = screen.getByRole('button', { name: '写邮件' });
    fireEvent.click(composeBtn);
    const dialog = await screen.findByRole('dialog');
    const subjectInput = within(dialog).getByLabelText(/主题/) as HTMLInputElement;
    fireEvent.change(subjectInput, { target: { value: '正在起草的重要询价草稿' } });

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_000);
    });
    await waitFor(() => {
      expect(within(dialog).getByText('已自动保存草稿')).toBeInTheDocument();
    });

    // Advancing 55s (>2 full 25s poll intervals) while ComposeDialog is open MUST NOT trigger inbox polling!
    const callsWhileComposingStart = listSpy.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(55_000);
    });
    expect(listSpy.mock.calls.length).toBe(callsWhileComposingStart);
    expect(subjectInput.value).toBe('正在起草的重要询价草稿');

    // 2. Close ComposeDialog -> when tab is hidden, polling skips cleanly
    fireEvent.click(within(dialog).getByLabelText('关闭写信窗口'));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    const visibilityDescriptor = Object.getOwnPropertyDescriptor(document, 'visibilityState');
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'hidden',
    });
    const callsWhileHidden = listSpy.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(26_000);
    });
    expect(listSpy.mock.calls.length).toBe(callsWhileHidden);

    // Restore visible -> after 25s while visible & online, silent polling runs automatically
    if (visibilityDescriptor) {
      Object.defineProperty(document, 'visibilityState', visibilityDescriptor);
    } else {
      Object.defineProperty(document, 'visibilityState', {
        configurable: true,
        get: () => 'visible',
      });
    }

    polledNewThread = true;
    const callsAfterClose = listSpy.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(25_500);
    });

    await waitFor(() => {
      expect(listSpy.mock.calls.length).toBeGreaterThan(callsAfterClose);
      expect(screen.getByText('后台静默轮询自动浮现的外部回信')).toBeInTheDocument();
    });

    // 3. Unmount cleans up interval and visibility listener cleanly
    const callsBeforeUnmount = listSpy.mock.calls.length;
    unmount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(listSpy.mock.calls.length).toBe(callsBeforeUnmount);
  });

  it('左侧栏唯一邮箱视角选择器联动文件夹计数、严格单一蓝色高亮、邮件模板移至左下角且中栏无重复筛选行', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    const mailNav = await screen.findByRole('navigation', { name: '邮件目录' });

    // 1. Only ONE mailbox scope selector exists (inside left sidebar), ZERO duplicate middle-column or bottom-left filter
    const allSelects = screen.getAllByTestId('mail-bot-filter-select');
    expect(allSelects).toHaveLength(1);
    expect(mailNav.contains(allSelects[0])).toBe(true);
    expect(screen.queryByText('我的 Bot 邮箱')).not.toBeInTheDocument();
    expect(screen.queryByText('邮箱归属')).not.toBeInTheDocument();

    // Option labels use clean readable names without awkward trailing "@"
    const options = Array.from((allSelects[0] as HTMLSelectElement).options).map(
      (o) => o.textContent ?? '',
    );
    expect(options[0]).toBe('全部邮箱（汇总）');
    expect(options.every((label) => !label.endsWith('@'))).toBe(true);

    // 2. Single active highlight invariant: initially ONLY 收件箱 has aria-current="page"
    const initialActive = mailNav.querySelectorAll('[aria-current="page"]');
    expect(initialActive).toHaveLength(1);
    expect(initialActive[0].textContent).toContain('收件箱');

    // Click a business label -> ONLY that label is highlighted, 收件箱 is unhighlighted
    const tagBtn = await within(mailNav).findByRole('button', { name: '储能变流器询价' });
    await user.click(tagBtn);
    const activeAfterTag = mailNav.querySelectorAll('[aria-current="page"]');
    expect(activeAfterTag).toHaveLength(1);
    expect(activeAfterTag[0].textContent).toContain('储能变流器询价');

    // Switch back to 收件箱 -> ONLY 收件箱 is highlighted
    await user.click(within(mailNav).getByRole('button', { name: /收件箱/ }));
    const activeBackToInbox = mailNav.querySelectorAll('[aria-current="page"]');
    expect(activeBackToInbox).toHaveLength(1);
    expect(activeBackToInbox[0].textContent).toContain('收件箱');

    // 3. 邮件模板 button moved cleanly into bottom of left sidebar
    const tplBtn = within(mailNav).getByTestId('mail-templates-btn');
    expect(tplBtn).toHaveTextContent('邮件模板');
  });
});
