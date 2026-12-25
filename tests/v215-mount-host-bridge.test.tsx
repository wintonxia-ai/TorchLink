import fs from 'node:fs';
import path from 'node:path';
import { createRef } from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createControlPlaneHeartbeat,
  extractTorchLinkHttpErrorDetails,
  isGatewayHtmlForbiddenError,
  TorchLinkHttpError,
  type TorchlingHostActionRequest,
  type TorchlingHostActionResult,
  type TorchlingMountHandle,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';

describe('TorchLink V2.15：@torchlink/torchling-mount 2.6.0 宿主协同桥接、Keep-Alive 停轮询与心跳撤权透传', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('版本号升级为 2.6.0；独立版与旧版宿主不渲染任何宿主协作按钮（100% 向后兼容）', async () => {
    const pkgJson = JSON.parse(
      fs.readFileSync(
        path.resolve(process.cwd(), 'packages/torchling-mount/package.json'),
        'utf8',
      ),
    ) as { version: string };
    expect(pkgJson.version).toMatch(/^2\.(?:[6-9]|[1-9]\d+)\.\d+$/);

    const adapter = new MockDataAdapter('normal_daily');
    const { rerender } = render(<TorchlingMount adapter={adapter} hostMode="standalone" activeApp="mail" />);
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });
    expect(screen.queryByRole('button', { name: '转为任务' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '转为日程' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '存微盘' })).not.toBeInTheDocument();

    // Legacy embedded host without hostCapabilities / onHostAction -> zero extra buttons
    rerender(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);
    await screen.findByTestId('torchling-embedded-workspace-bar');
    expect(screen.queryByRole('button', { name: '转为任务' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '转为日程' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '存微盘' })).not.toBeInTheDocument();
  });

  it('mail.ready 去重上报 + 能力门控三动作（转为任务/转为日程/存微盘）+ 草稿保存 mail.draftSaved + 宿主拒绝/抛错不锁死', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const receivedActions: TorchlingHostActionRequest[] = [];

    const onHostAction = vi.fn(
      async (req: TorchlingHostActionRequest): Promise<TorchlingHostActionResult | void> => {
        receivedActions.push(req);
        if (req.type === 'mail.toTask') {
          return {
            v: 1,
            type: 'host.action.result',
            requestId: req.requestId,
            status: 'created',
            resourceRef: 'task:t_99',
            message: '已转为任务 #99',
          };
        }
        if (req.type === 'mail.toSchedule') {
          return {
            v: 1,
            type: 'host.action.result',
            requestId: req.requestId,
            status: 'denied',
            errorCode: 'NO_CALENDAR_SCOPE',
            message: '当前空间未开通日程写入权限',
          };
        }
        if (req.type === 'mail.saveAttachment') {
          throw new Error('微盘服务临时不可用');
        }
      },
    );

    render(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        hostCapabilities={{
          protocolVersion: 1,
          toTask: true,
          toSchedule: true,
          saveAttachment: true,
          pickMail: true,
          openDraft: true,
          focusThread: true,
        }}
        onHostAction={onHostAction}
      />,
    );

    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });

    // 1. mail.ready emitted exactly once per sessionEpoch
    await waitFor(() => {
      const readyEvents = receivedActions.filter((a) => a.type === 'mail.ready');
      expect(readyEvents).toHaveLength(1);
      expect(readyEvents[0]).toMatchObject({
        v: 1,
        type: 'mail.ready',
        payload: {
          protocolVersion: 1,
          authState: 'authenticated',
          sessionEpoch: 1,
        },
      });
    });

    // 2. Click 「转为任务」 -> emits mail.toTask without JWT/Cookie/bodyHtml/bytes
    const toTaskBtns = await screen.findAllByRole('button', { name: '转为任务' });
    await user.click(toTaskBtns[0]!);
    await screen.findByText('已转为任务 #99');
    const toTaskReq = receivedActions.find((a) => a.type === 'mail.toTask')!;
    expect(toTaskReq).toBeTruthy();
    expect(toTaskReq.v).toBe(1);
    expect(toTaskReq.mailboxId).toBeTruthy();
    expect(toTaskReq.threadId).toBeTruthy();
    expect(toTaskReq.messageId).toBeTruthy();
    expect(toTaskReq.revision).toBeTruthy();
    expect(toTaskReq.payload).toMatchObject({
      subject: expect.any(String),
      senderEmail: expect.any(String),
      senderDisplay: expect.any(String),
      sentAtIso: expect.any(String),
    });
    expect(JSON.stringify(toTaskReq)).not.toContain('bodyHtml');

    // 3. Click 「转为日程」 -> host returns denied -> local error banner only, NEVER locks out page
    const toScheduleBtns = screen.getAllByRole('button', { name: '转为日程' });
    await user.click(toScheduleBtns[0]!);
    await screen.findByText('当前空间未开通日程写入权限');
    expect(screen.queryByText(/暂无访问权限/)).not.toBeInTheDocument();
    const toSchedReq = receivedActions.find((a) => a.type === 'mail.toSchedule')!;
    expect(toSchedReq.payload).toMatchObject({ timeZone: expect.any(String) });

    // 4. Click 「存微盘」 -> host throws -> local error feedback only, payload has metadata only (zero bytes)
    const saveAttBtns = screen.getAllByRole('button', { name: '存微盘' });
    await user.click(saveAttBtns[0]!);
    await screen.findByText('微盘服务临时不可用');
    expect(screen.getByTestId('torchling-embedded-workspace-bar')).toBeInTheDocument();
    const saveAttReq = receivedActions.find((a) => a.type === 'mail.saveAttachment')!;
    expect(saveAttReq.payload).toMatchObject({
      attachmentId: expect.any(String),
      name: expect.any(String),
      contentType: expect.any(String),
      sha256: expect.any(String),
    });

    // 5. Save a draft via ComposeDialog -> emits mail.draftSaved
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const composeDialog = await screen.findByRole('dialog');
    await user.type(within(composeDialog).getByLabelText('主题'), 'V2.15 草稿联动验证');
    await user.click(within(composeDialog).getByRole('button', { name: '存草稿' }));
    await waitFor(() => {
      const draftEv = receivedActions.find((a) => a.type === 'mail.draftSaved');
      expect(draftEv).toBeTruthy();
      expect(draftEv?.payload).toMatchObject({
        draftId: expect.any(String),
      });
    });
  });

  it('命令式 TorchlingMountHandle：openDraft（仅预填不自动发信）、focusThread、refresh 与 pickMail（选中/取消/并发打断/卸载必结算）', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const sendSpy = vi.spyOn(adapter, 'sendMailAction');
    const receivedActions: TorchlingHostActionRequest[] = [];
    const mountRef = createRef<TorchlingMountHandle>();

    const { unmount } = render(
      <TorchlingMount
        ref={mountRef}
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        hostCapabilities={{
          protocolVersion: 1,
          pickMail: true,
          openDraft: true,
          focusThread: true,
        }}
        onHostAction={(req) => {
          receivedActions.push(req);
        }}
      />,
    );

    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });
    expect(mountRef.current).toBeTruthy();

    // 1. openDraft prefills safe fields and NEVER auto-sends
    act(() => {
      mountRef.current!.openDraft({
        mode: 'new',
        to: ['sales@starlight.example', 'quote@beichen.example'],
        cc: ['pm@acme.example'],
        subject: '宿主发起预填草稿',
        body: '请确认交付计划。',
      });
    });
    const composeDialog = await screen.findByRole('dialog');
    expect((within(composeDialog).getByLabelText(/收件人/) as HTMLInputElement).value).toContain(
      'sales@starlight.example',
    );
    expect((within(composeDialog).getByLabelText('主题') as HTMLInputElement).value).toBe(
      '宿主发起预填草稿',
    );
    expect(sendSpy).not.toHaveBeenCalled();
    await user.click(within(composeDialog).getByRole('button', { name: '关闭写信窗口' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // 2. focusThread switches to mail and highlights target thread/message
    const allThreads = await adapter.listMailThreads();
    const secondThread = allThreads[1] ?? allThreads[0]!;
    const targetMsg = secondThread.messages[0]!;
    act(() => {
      mountRef.current!.focusThread(secondThread.id, targetMsg.id);
    });
    await screen.findByRole('heading', { name: secondThread.subject });
    await waitFor(() => {
      const focused = document.querySelector(`[data-message-id="${targetMsg.id}"][data-focused-message="true"]`);
      expect(focused).toBeTruthy();
    });

    // 3. pickMail: concurrent 2nd call cancels 1st Promise immediately; selecting resolves created + mail.referenceSelected
    let p1!: Promise<TorchlingHostActionResult>;
    let p2!: Promise<TorchlingHostActionResult>;
    act(() => {
      p1 = mountRef.current!.pickMail({ requestId: 'pick_first', title: '第一次选邮' });
      p2 = mountRef.current!.pickMail({ requestId: 'pick_second', title: '选择引用邮件' });
    });

    const r1 = await p1;
    expect(r1).toEqual({
      v: 1,
      type: 'host.action.result',
      requestId: 'pick_first',
      status: 'cancelled',
    });

    const pickDialog = await screen.findByTestId('torchling-pick-mail-dialog');
    const firstOption = await within(pickDialog).findByTestId(
      `pick-mail-option-${allThreads[0]!.id}-${allThreads[0]!.messages[0]!.id}`,
    );
    await user.click(firstOption);

    const r2 = await p2;
    expect(r2.status).toBe('created');
    expect(r2.requestId).toBe('pick_second');
    expect(r2.resourceRef).toContain(allThreads[0]!.id);
    const refEvent = receivedActions.find((a) => a.type === 'mail.referenceSelected');
    expect(refEvent).toBeTruthy();
    expect(refEvent?.payload).toMatchObject({
      snippet: expect.any(String),
      contentDigest: expect.any(String),
    });

    // 4. pickMail cancelled by user close button -> resolves status: 'cancelled'
    let p3!: Promise<TorchlingHostActionResult>;
    act(() => {
      p3 = mountRef.current!.pickMail({ requestId: 'pick_cancel_btn' });
    });
    const pickDialog3 = await screen.findByTestId('torchling-pick-mail-dialog');
    await user.click(within(pickDialog3).getByRole('button', { name: '取消' }));
    expect(await p3).toEqual({
      v: 1,
      type: 'host.action.result',
      requestId: 'pick_cancel_btn',
      status: 'cancelled',
    });

    // 5. refresh() resolves cleanly
    await act(async () => {
      await mountRef.current!.refresh();
    });

    // 6. Unmount while pickMail is open -> MUST settle pending Promise with status: 'cancelled'
    let pUnmount!: Promise<TorchlingHostActionResult>;
    act(() => {
      pUnmount = mountRef.current!.pickMail({ requestId: 'pick_unmount' });
    });
    await screen.findByTestId('torchling-pick-mail-dialog');
    unmount();
    expect(await pUnmount).toEqual({
      v: 1,
      type: 'host.action.result',
      requestId: 'pick_unmount',
      status: 'cancelled',
    });
  });

  it('Keep-Alive visible=false 立即停双轮询并中止在途请求；visible false->true 恢复并立即刷新；心跳 401/撤权 403 触发锁死与 mail.sessionInvalid', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const adapter = new MockDataAdapter('normal_daily');
    const healthSpy = vi.spyOn(adapter, 'getControlPlaneHealth');
    const listThreadsSpy = vi.spyOn(adapter, 'listMailThreads');
    const hostActions: TorchlingHostActionRequest[] = [];

    const { rerender } = render(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        visible={true}
        onHostAction={(req) => {
          hostActions.push(req);
        }}
      />,
    );

    await screen.findByTestId('torchling-embedded-workspace-bar');
    await waitFor(() => {
      expect(hostActions.some((a) => a.type === 'mail.ready')).toBe(true);
    });

    // Hide Keep-Alive tab -> clear both 20s heartbeat and 25s silent inbox polling
    rerender(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        visible={false}
        onHostAction={(req) => {
          hostActions.push(req);
        }}
      />,
    );

    healthSpy.mockClear();
    listThreadsSpy.mockClear();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(healthSpy).not.toHaveBeenCalled();
    expect(listThreadsSpy).not.toHaveBeenCalled();

    // Show Keep-Alive tab (false -> true) -> immediately fires 1 heartbeat probe + silent inbox refresh
    rerender(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        visible={true}
        onHostAction={(req) => {
          hostActions.push(req);
        }}
      />,
    );

    await waitFor(() => {
      expect(healthSpy).toHaveBeenCalledTimes(1);
      expect(listThreadsSpy.mock.calls.length).toBeGreaterThanOrEqual(1);
    });

    // Next 20s heartbeat returns structured revocation 403 -> MUST NOT be swallowed as offline;
    // locks out workspace and emits mail.sessionInvalid once!
    healthSpy.mockRejectedValueOnce(
      new TorchLinkHttpError('403_FORBIDDEN', '会话已被撤销', 403, {
        path: '/health/control-plane',
        method: 'GET',
        isStructuredJson: true,
        serverCode: '403_FORBIDDEN',
        reason: 'session_revoked',
      }),
    );

    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_500);
    });

    await screen.findByText(/暂无访问权限（403）/);
    const invalidEvents = hostActions.filter((a) => a.type === 'mail.sessionInvalid');
    expect(invalidEvents).toHaveLength(1);
    expect(invalidEvents[0]).toMatchObject({
      v: 1,
      type: 'mail.sessionInvalid',
      payload: {
        reason: 'session_revoked',
        statusCode: 403,
        authState: 'invalid',
        sessionEpoch: 1,
      },
    });
  });

  it('createControlPlaneHeartbeat 单测：401 鉴权失效直接触发 onAuthError 而不吞为 offline', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const initial = await adapter.getControlPlaneHealth();
    vi.spyOn(adapter, 'getControlPlaneHealth').mockRejectedValueOnce(
      new TorchLinkHttpError('401_UNAUTHENTICATED', '登录态已失效', 401),
    );
    const onHealthUpdate = vi.fn();
    const onAuthError = vi.fn();

    const monitor = createControlPlaneHeartbeat(adapter, initial, {
      onHealthUpdate,
      onAuthError,
    });
    await monitor.probe();
    expect(onAuthError).toHaveBeenCalledTimes(1);
    expect(onHealthUpdate).not.toHaveBeenCalled();
    monitor.stop();
  });

  it('[P2-5] HttpDataAdapter.getMailMessageRef 解析结构化 JSON 403 与 WAF HTML 403，且撤权切换 bootError 时打开中的 pickMail 立即 resolve cancelled', async () => {
    // 1. Structured JSON 403 & WAF HTML 403 parsing on getMailMessageRef
    let callIdx = 0;
    const fakeFetch = vi.fn(async () => {
      callIdx += 1;
      if (callIdx === 1) {
        return new Response(
          JSON.stringify({
            code: '403_FORBIDDEN',
            reason: 'mailbox_access_forbidden',
            message: '无权查看同事个人邮件',
          }),
          { status: 403, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('<html><body>403 WAF Blocked</body></html>', {
        status: 403,
        headers: { 'Content-Type': 'text/html' },
      });
    });

    const httpAdapter = new HttpDataAdapter({
      baseUrl: '/api/v1/torchlink',
      fetchImpl: fakeFetch as unknown as typeof fetch,
    });

    let err1: unknown;
    try {
      await httpAdapter.getMailMessageRef('thr_1', 'msg_1');
    } catch (e) {
      err1 = e;
    }
    expect(err1).toBeInstanceOf(TorchLinkHttpError);
    expect(extractTorchLinkHttpErrorDetails(err1)).toMatchObject({
      isStructuredJson: true,
      serverCode: '403_FORBIDDEN',
      reason: 'mailbox_access_forbidden',
    });
    expect(isGatewayHtmlForbiddenError(err1)).toBe(false);

    let err2: unknown;
    try {
      await httpAdapter.getMailMessageRef('thr_1', 'msg_1');
    } catch (e) {
      err2 = e;
    }
    expect(err2).toBeInstanceOf(TorchLinkHttpError);
    expect(isGatewayHtmlForbiddenError(err2)).toBe(true);

    // 2. Open pickMail while session gets revoked -> MUST immediately settle with status: 'cancelled'
    const adapter = new MockDataAdapter('normal_daily');
    const mountRef = createRef<TorchlingMountHandle>();
    const hostActions: TorchlingHostActionRequest[] = [];

    render(
      <TorchlingMount
        ref={mountRef}
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        onHostAction={(req) => {
          hostActions.push(req);
        }}
      />,
    );

    await screen.findByTestId('torchling-embedded-workspace-bar');

    // Make listMailThreads reject with 401 when pickMail fetches
    vi.spyOn(adapter, 'listMailThreads').mockRejectedValueOnce(
      new TorchLinkHttpError('401_UNAUTHENTICATED', '会话已过期', 401),
    );

    let pickPromise!: Promise<TorchlingHostActionResult>;
    act(() => {
      pickPromise = mountRef.current!.pickMail({ requestId: 'pick_revoked_01' });
    });

    const pickRes = await pickPromise;
    expect(pickRes).toEqual({
      v: 1,
      type: 'host.action.result',
      requestId: 'pick_revoked_01',
      status: 'cancelled',
    });
    await screen.findByText(/登录状态已失效（401）/);
    expect(hostActions.some((a) => a.type === 'mail.sessionInvalid')).toBe(true);
  });
});
