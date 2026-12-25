import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  HostContext,
  type DataAdapter,
  type HostContextValue,
  type MailThread,
  type PreSendCheckRequest,
  type PreSendCheckResult,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';
import { ComposeDialog } from '../src/components/ComposeDialog';

async function buildHostContextValue(adapter: DataAdapter): Promise<HostContextValue> {
  const session = await adapter.getSessionMe();
  const controlPlaneHealth = await adapter.getControlPlaneHealth();
  const syncHealth = await adapter.getMailboxSyncHealth(session.mailboxId);
  return {
    adapter,
    dataMode: adapter.mode,
    runtimeMode: adapter.mode,
    milestoneMode: 'internal',
    hostKind: 'torchling',
    hostMode: 'torchling-embedded',
    resolvedTheme: 'light',
    session,
    controlPlaneHealth,
    syncHealth,
    activeApp: 'mail',
    globalSearch: '',
    setGlobalSearch: vi.fn(),
    navigateToApp: vi.fn(),
    clearNavigationParams: vi.fn(),
    openCompose: vi.fn(),
    composeOpen: true,
    refreshShellHealth: vi.fn(async () => undefined),
  };
}

function makePreSendResult(
  actionId: string,
  recipient: string,
  overrides?: Partial<PreSendCheckResult>,
): PreSendCheckResult {
  const freeze = {
    actionId,
    approvalId: `apr_${actionId}`,
    bindingDigest: `digest_${actionId}`,
    fencingEpoch: 1,
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
    recipientEmail: recipient,
    bindingSnapshot: {
      mailboxAddress: 'qa-member1@company.example',
      senderMode: 'human' as const,
      botId: null,
      fencingEpoch: 1,
      recipientEmail: recipient,
      cc: [],
      subject: '测试主题',
      bodyDigest: 'b1',
      attachmentsDigest: 'a1',
      quotedDigest: 'q1',
      isolatedThreadScope: `new:${recipient}`,
    },
  };
  return {
    canSendImmediately: true,
    isCrossVendorRfq: false,
    isolatedPreviews: [
      {
        recipientEmail: recipient,
        vendorName: recipient,
        subject: '测试主题',
        body: '正文',
        attachments: [],
        isolatedThreadTitle: `${recipient} · 独立会话`,
        systemChecked: true,
        approvalFreeze: freeze,
      },
    ],
    primaryFreeze: freeze,
    ...overrides,
  };
}

function makeThread(overrides: Partial<MailThread>): MailThread {
  return {
    id: 'm_v214_1',
    folder: 'sent',
    unread: false,
    pending: false,
    starred: false,
    labels: [],
    fromName: '发往 甲',
    fromEmail: 'qa-lead@company.example',
    participants: ['qa-lead@company.example', 'qa-member1@company.example'],
    timeLabel: '14:20',
    subject: '普通内部测试邮件',
    snippet: '这是一封不带业务标签的普通内部测试邮件。',
    verificationLevel: 'E2',
    verifyLabel: '已发送 · 自建内核已受理',
    botHandling: false,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [
      {
        id: 'msg_v214_1',
        outgoing: true,
        senderDisplay: '乙（qa-member1@company.example）',
        senderEmail: 'qa-member1@company.example',
        timeLabel: '14:20',
        sentAtIso: '2026-12-23T06:20:00.000Z',
        bodyText: '这是一封不带业务标签的普通内部测试邮件。',
        attachments: [],
      },
    ],
    securityDetails: {
      atSendTime: '发信时记录',
      currentStatus: '当前状态',
      coverageGap: '覆盖缺口',
      inboundDomainCheck: {
        level: 'E2',
        spf: 'pass',
        dkim: 'pass',
        dmarc: 'pass',
        summary: '企业自述发件声明',
      },
    },
    ...overrides,
  };
}

describe('V2.14 清除默认演示标签兜底与 ComposeDialog pre-send-check 防抖及竞态防护', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('任务 1（前端）：空标签普通租户在已发送与收件列表中 0 出现「储能变流器询价」，且批量操作栏无默认演示标签兜底', async () => {
    const user = userEvent.setup();
    const mock = new MockDataAdapter('normal_daily');
    const session = {
      ...(await mock.getSessionMe()),
      name: '乙',
      mailboxAddress: 'qa-member1@company.example',
    };
    const health = await mock.getControlPlaneHealth();
    const syncHealth = await mock.getMailboxSyncHealth(session.mailboxId);

    const sentThread = makeThread({
      id: 'm_sent_plain_1',
      folder: 'sent',
      subject: '乙发往甲的普通测试邮件一',
      labels: [],
    });
    const inboxThread = makeThread({
      id: 'm_inbox_plain_1',
      folder: 'inbox',
      subject: '甲回复乙的普通测试邮件',
      fromName: '甲',
      labels: [],
      messages: [
        {
          id: 'msg_in_1',
          outgoing: false,
          senderDisplay: '甲',
          senderEmail: 'qa-lead@company.example',
          timeLabel: '14:25',
          sentAtIso: '2026-12-23T06:25:00.000Z',
          bodyText: '收到，一切正常。',
          attachments: [],
        },
      ],
    });
    const allThreads = [inboxThread, sentThread];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/session/me') && method === 'GET') {
        return new Response(JSON.stringify(session), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/health/control-plane') && method === 'GET') {
        return new Response(JSON.stringify(health), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/sync-health') && method === 'GET') {
        return new Response(JSON.stringify(syncHealth), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/bots') && method === 'GET') {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/drafts') && method === 'GET') {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/templates') && method === 'GET') {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/mail/threads') && method === 'GET') {
        const parsed = new URL(url, 'http://localhost');
        const folder = parsed.searchParams.get('folder');
        const result = folder ? allThreads.filter((t) => t.folder === folder) : allThreads;
        return new Response(JSON.stringify(result), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1/torchlink', fetchImpl: mockFetch });
    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);

    expect(
      await screen.findByRole('heading', { name: '甲回复乙的普通测试邮件' }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/储能变流器询价/)).not.toBeInTheDocument();
    expect(screen.queryByText('业务标签')).not.toBeInTheDocument();

    // Switch to Sent folder -> ZERO 储能变流器询价 badge
    const nav = screen.getByRole('navigation', { name: '邮件目录' });
    await user.click(within(nav).getByRole('button', { name: /已发送/ }));
    expect(
      await screen.findByRole('heading', { name: '乙发往甲的普通测试邮件一' }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/储能变流器询价/)).not.toBeInTheDocument();

    // Select the sent thread -> bulk bar must NOT render fallback 标签 button when allLabels is empty
    const checkbox = screen.getByRole('checkbox', { name: /选择邮件 乙发往甲的普通测试邮件一/ });
    await user.click(checkbox);
    expect(screen.getByText('已选 1 封')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '标签' })).not.toBeInTheDocument();
  });

  it('任务 2a（防抖 + 邮箱结构门禁）：逐键快速输入 qa-lead@company.example 防抖后仅触发 1 次 pre-send-check（不合法半截输入触发 0 次）', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const hostValue = await buildHostContextValue(adapter);
    vi.useFakeTimers();
    const preSendSpy = vi
      .spyOn(adapter, 'preSendCheck')
      .mockImplementation(async (req: PreSendCheckRequest) =>
        makePreSendResult('act_debounced_1', req.recipients[0] || 'qa-lead@company.example'),
      );

    render(
      <HostContext.Provider value={hostValue}>
        <ComposeDialog
          open
          preset={{ mode: 'new' }}
          onOpenChange={vi.fn()}
          onSentOrSaved={vi.fn()}
        />
      </HostContext.Provider>,
    );

    // Flush initial bots/templates promises
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const toInput = screen.getByLabelText(/收件人/) as HTMLInputElement;
    const fullEmail = 'qa-lead@company.example';

    // Simulate rapid keystroke-by-keystroke typing (20ms between keys)
    for (let i = 1; i <= fullEmail.length; i += 1) {
      fireEvent.change(toInput, { target: { value: fullEmail.slice(0, i) } });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(20);
      });
    }

    // Halfway / right after finishing typing (before 350ms debounce elapses): 0 calls!
    expect(preSendSpy).toHaveBeenCalledTimes(0);

    // Also verify incomplete email `qa-lead@t` NEVER fires even after waiting 1000ms
    fireEvent.change(toInput, { target: { value: 'qa-lead@t' } });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(0);

    // Now type full valid email rapidly again and wait 350ms -> EXACTLY 1 call!
    for (let i = 1; i <= fullEmail.length; i += 1) {
      fireEvent.change(toInput, { target: { value: fullEmail.slice(0, i) } });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(15);
      });
    }
    expect(preSendSpy).toHaveBeenCalledTimes(0);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(1);
    expect(preSendSpy.mock.calls[0]?.[0].recipients).toEqual(['qa-lead@company.example']);
  });

  it('任务 2b（竞态防护）：慢返回的旧 pre-send-check 响应不会覆盖最新输入状态且旧请求信号被取消', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const hostValue = await buildHostContextValue(adapter);
    vi.useFakeTimers();

    let resolveFirst!: (val: PreSendCheckResult) => void;
    let firstSignal: AbortSignal | undefined;
    let callIdx = 0;

    const preSendSpy = vi
      .spyOn(adapter, 'preSendCheck')
      .mockImplementation((req: PreSendCheckRequest, options?: { signal?: AbortSignal }) => {
        callIdx += 1;
        if (callIdx === 1) {
          firstSignal = options?.signal;
          return new Promise<PreSendCheckResult>((resolve) => {
            resolveFirst = resolve;
          });
        }
        return Promise.resolve(
          makePreSendResult('act_latest_2', req.recipients[0] || 'qa-lead@company.example'),
        );
      });

    render(
      <HostContext.Provider value={hostValue}>
        <ComposeDialog
          open
          preset={{ mode: 'new', to: 'qa-lead@company.example', subject: '测试', body: '旧草稿' }}
          onOpenChange={vi.fn()}
          onSentOrSaved={vi.fn()}
        />
      </HostContext.Provider>,
    );

    // Trigger 1st (slow) debounced preSendCheck
    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(1);
    expect(firstSignal?.aborted).toBe(false);

    // Edit body -> immediately marks stale, aborts 1st request, schedules 2nd
    const bodyInput = screen.getByLabelText('正文');
    fireEvent.change(bodyInput, { target: { value: '最新安全正文' } });
    expect(firstSignal?.aborted).toBe(true);
    expect(screen.getByRole('dialog')).toHaveAttribute('data-precheck-stale', 'true');

    // Trigger 2nd (fast) preSendCheck and let it resolve cleanly
    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByRole('dialog')).toHaveAttribute('data-precheck-stale', 'false');
    expect(screen.getByRole('button', { name: '发送邮件' })).not.toBeDisabled();

    // Now resolve the 1st slow request late with a high-risk block -> MUST be ignored!
    await act(async () => {
      resolveFirst(
        makePreSendResult('act_stale_1', 'qa-lead@company.example', {
          canSendImmediately: false,
          blockedReason: '旧响应误拦截',
          highRiskDualApproval: {
            phrase: '先留两台',
            friendlyMessage: '这句话可能表示同意留货，已暂停自动回复与直接发送',
            originalQuote: '先留两台',
            routedTo: ['采购总监 李明', '法务部'],
            cannotAutoRelease: true,
          },
        }),
      );
      await Promise.resolve();
    });

    expect(screen.queryByText(/这句话可能表示同意留货/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: '发送邮件' })).not.toBeDisabled();
  });

  it('任务 2c（防抖窗口内立即发送）：先取消待触发定时器并同步执行新鲜 pre-send-check，按最新结果携带新 actionId 发送或在拦截时留在弹窗不误发', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const hostValue = await buildHostContextValue(adapter);
    vi.useFakeTimers();
    let seq = 0;

    const preSendSpy = vi
      .spyOn(adapter, 'preSendCheck')
      .mockImplementation(async (req: PreSendCheckRequest) => {
        seq += 1;
        const recipient = req.recipients[0] || 'qa-lead@company.example';
        if (req.body.includes('同意先留两台')) {
          return makePreSendResult(`act_blocked_${seq}`, recipient, {
            canSendImmediately: false,
            blockedReason: '检测到疑似留货承诺，已暂停发送',
            highRiskDualApproval: {
              phrase: '同意先留两台',
              friendlyMessage: '这句话可能表示同意留货，已暂停自动回复与直接发送',
              originalQuote: '同意先留两台',
              routedTo: ['采购总监 李明', '法务部'],
              cannotAutoRelease: true,
            },
          });
        }
        return makePreSendResult(`act_fresh_${seq}`, recipient);
      });

    const sendSpy = vi.spyOn(adapter, 'sendMailAction').mockResolvedValue({
      actions: [],
      createdThreads: [makeThread({ id: 'm_sent_fresh' })],
      blocked: false,
      message: '已发送',
    });

    // --- Subcase 1: Edit high-risk text & click Send BEFORE 350ms debounce fires -> MUST block & NOT send ---
    const onOpenChangeBlocked = vi.fn();
    const { unmount } = render(
      <HostContext.Provider value={hostValue}>
        <ComposeDialog
          open
          preset={{ mode: 'new', to: 'qa-lead@company.example', subject: '初始', body: '正常正文' }}
          onOpenChange={onOpenChangeBlocked}
          onSentOrSaved={vi.fn()}
        />
      </HostContext.Provider>,
    );

    // Let initial clean pre-check settle
    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(1);

    // Modify body to high-risk phrase and IMMEDIATELY click Send (only 50ms elapsed, before 350ms debounce!)
    fireEvent.change(screen.getByLabelText('正文'), { target: { value: '好的，同意先留两台。' } });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(50);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(1); // debounce has NOT fired yet

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '发送邮件' }));
      await Promise.resolve();
      await Promise.resolve();
    });

    // Fresh pre-check executed immediately and blocked; sendMailAction NOT called; dialog stays open
    expect(preSendSpy).toHaveBeenCalledTimes(2);
    expect(sendSpy).toHaveBeenCalledTimes(0);
    expect(onOpenChangeBlocked).not.toHaveBeenCalledWith(false);
    expect(screen.getByText(/这句话可能表示同意留货/)).toBeInTheDocument();
    expect(screen.getByText('检测到疑似留货承诺，已暂停发送')).toBeInTheDocument();

    // Advancing timers past 350ms must NOT fire a duplicate debounced pre-send-check!
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(2);

    unmount();
    preSendSpy.mockClear();
    sendSpy.mockClear();

    // --- Subcase 2: Edit clean text & click Send BEFORE 350ms debounce fires -> MUST cancel timer & send with fresh actionId ---
    const onOpenChangeSent = vi.fn();
    render(
      <HostContext.Provider value={hostValue}>
        <ComposeDialog
          open
          preset={{ mode: 'new', to: 'qa-lead@company.example', subject: '测试', body: '初版' }}
          onOpenChange={onOpenChangeSent}
          onSentOrSaved={vi.fn()}
        />
      </HostContext.Provider>,
    );

    // Edit body right away (before initial debounce fires) and click Send within 40ms
    fireEvent.change(screen.getByLabelText('正文'), { target: { value: '最终确认正文' } });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(40);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(0);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '发送邮件' }));
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(preSendSpy).toHaveBeenCalledTimes(1);
    expect(preSendSpy.mock.calls[0]?.[0].body).toBe('最终确认正文');
    expect(sendSpy).toHaveBeenCalledTimes(1);
    expect(sendSpy.mock.calls[0]?.[0]).toBe(`act_fresh_${seq}`);
    expect(onOpenChangeSent).toHaveBeenCalledWith(false);

    // Advancing past 350ms must NOT fire any lingering debounce timer
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    expect(preSendSpy).toHaveBeenCalledTimes(1);
  });
});
