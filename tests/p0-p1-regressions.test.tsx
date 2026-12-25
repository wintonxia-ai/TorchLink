import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  createControlPlaneHeartbeat,
  PrivateFreeBusyBlockSchema,
  TorchLinkHttpError,
} from '@torchlink/core-sdk';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

describe('双独立验收全部 P0 + P1 专项回归测试', () => {
  it('[P0-1 + R-P1-3] 分家草稿重开完整保留独立正文与待重审锁定；改共用正文要求重新本人确认', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    await user.type(
      screen.getByLabelText(/收件人/),
      'a@one.example,b@two.example,c@three.example',
    );
    await user.type(screen.getByLabelText('主题'), 'QA345');
    await user.type(screen.getByLabelText('正文'), 'Shared');
    await user.click(screen.getByRole('button', { name: '添加询价附件' }));

    // 展开 3 封独立预览，把第一封独立正文改为 Only A
    expect(await screen.findByText(/将分别发送 3 封 · 逐封查看/)).toBeInTheDocument();
    const vendorBody = screen.getByLabelText('本封独立正文');
    await user.clear(vendorBody);
    await user.type(vendorBody, 'Only A');

    const tabs = screen.getAllByRole('tab');
    expect(within(tabs[0]).getByText('需重审')).toBeInTheDocument();
    expect(within(tabs[1]).getByText('待本人确认')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '分别发送 3 封' })).toBeDisabled();

    // 点存草稿 -> 关闭 -> 从草稿箱继续编辑
    await user.click(screen.getByRole('button', { name: '存草稿' }));
    await user.click(screen.getByLabelText('关闭写信窗口'));

    await user.click(screen.getByRole('button', { name: /草稿箱/ }));
    expect(await screen.findByText('QA345')).toBeInTheDocument();
    const editBtns = screen.getAllByRole('button', { name: '继续编辑' });
    await user.click(editBtns[0]);

    // 验证重开后：A 仍为 Only A，仍处于“需重审”，发送按钮仍然禁用！
    const reopenedBody = (await screen.findByLabelText('本封独立正文')) as HTMLTextAreaElement;
    expect(reopenedBody.value).toBe('Only A');
    const reopenedTabs = screen.getAllByRole('tab');
    expect(within(reopenedTabs[0]).getByText('需重审')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '分别发送 3 封' })).toBeDisabled();

    // 确认 B 后再修改共用正文 -> B 必须重新回到“待本人确认”（R-P1-3）
    await user.click(reopenedTabs[1]);
    await user.click(screen.getByRole('button', { name: '本人确认本封' }));
    expect(within(reopenedTabs[1]).getByText('本人已确认')).toBeInTheDocument();

    await user.type(screen.getByLabelText('正文'), ' Updated');
    await waitFor(() => {
      expect(within(screen.getAllByRole('tab')[1]).getByText('待本人确认')).toBeInTheDocument();
    });
  });

  it('[R-P1-1] 关闭写信弹窗前自动保存草稿，保存失败时保留窗口并提示错误不丢稿', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    // 1. 正常输入后直接点 × 关闭 -> 自动保存进草稿箱
    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    await user.type(screen.getByLabelText('主题'), '关闭自动保存测试');
    await user.type(screen.getByLabelText('正文'), '不丢稿正文内容');
    await user.click(screen.getByLabelText('关闭写信窗口'));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    const drafts = await adapter.listDrafts();
    expect(drafts.some((d) => d.subject === '关闭自动保存测试')).toBe(true);

    // 2. 模拟 saveDraft 失败 -> 点 × 时保留窗口并提示错误
    const failSpy = vi.spyOn(adapter, 'saveDraft').mockRejectedValueOnce(new Error('磁盘已满'));
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    await user.type(screen.getByLabelText('主题'), '失败保窗测试');
    await user.click(screen.getByLabelText('关闭写信窗口'));

    expect(await screen.findByText(/保存草稿失败：磁盘已满/)).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    failSpy.mockRestore();
  });

  it('[P0-2] 日历新建日程双层拦截多供应商邮箱输入（禁止跨供应商共享会议）', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="calendar" />);

    await user.click(await screen.findByRole('button', { name: '新建日程' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('日程标题'), '技术交流');
    await user.type(
      within(dialog).getByLabelText(/外部受邀邮箱/),
      'a@one.example,b@two.example',
    );

    expect(await within(dialog).findByText(/单家隔离邀约每次仅可填写 1 个受邀邮箱/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: '创建并发送邀请' })).toBeDisabled();

    // 适配器层同样硬拦截
    await expect(
      adapter.validateAndSendCalendarProposal({
        mode: 'create',
        title: '非法多供应商会议',
        attendeeEmail: 'a@one.example,b@two.example',
        date: '2026-12-25',
        startTime: '10:00',
        endTime: '10:45',
        timezone: 'GMT+8',
      }),
    ).rejects.toThrow(/单家隔离邀约每次仅可填写 1 个受邀邮箱/);
  });

  it('[P0-4] 心跳超时中止并维护动态时间戳；离线态禁用写操作且 TorchlingMount 展示逃生条与冷启动 403 容错', async () => {
    const user = userEvent.setup();

    // 1. Heartbeat 动态时间戳 + AbortController 超时降级
    const mockAdapter = new MockDataAdapter('normal_daily');
    const health0 = await mockAdapter.getControlPlaneHealth();
    let probeCount = 0;
    const abortObserved: boolean[] = [];
    const customHealthSpy = vi
      .spyOn(mockAdapter, 'getControlPlaneHealth')
      .mockImplementation(async (signal?: AbortSignal) => {
        probeCount += 1;
        if (probeCount === 1) {
          return { ...health0, lastHeartbeatAt: '2026-12-18 17:02' };
        }
        return new Promise((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            abortObserved.push(true);
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      });

    const updates: string[] = [];
    const hb = createControlPlaneHeartbeat(mockAdapter, health0, {
      timeoutMs: 30,
      onHealthUpdate: (h) => updates.push(`${h.status}:${h.lastHeartbeatAt}`),
    });

    await hb.probe();
    const offlineRes = await hb.probe();
    hb.stop();
    customHealthSpy.mockRestore();

    expect(abortObserved).toEqual([true]);
    expect(offlineRes.status).toBe('offline');
    // 断联后保留的是最新一次成功心跳 17:02，而非过时的初始 16:54
    expect(offlineRes.lastHeartbeatAt).toBe('2026-12-18 17:02');
    expect(updates).toEqual(['healthy:2026-12-18 17:02', 'offline:2026-12-18 17:02']);

    // 2. 离线态下禁用写操作按钮 + 适配器 fail-closed
    const offlineAdapter = new MockDataAdapter('sent_lag_offline');
    const { unmount: unmountShell } = render(<StandaloneShellApp adapter={offlineAdapter} />);
    expect(await screen.findByText(/连接已中断 · 界面离线不代表 Bot 已停发/)).toBeInTheDocument();
    expect(screen.queryByText('当前协作 Bot')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '写邮件' }));
    expect(await screen.findByRole('button', { name: '控制面离线 · 暂停发送' })).toBeDisabled();
    await user.click(screen.getByLabelText('关闭写信窗口'));

    await user.click(screen.getByRole('button', { name: '我的 Bot' }));
    expect(await screen.findByRole('button', { name: '停用并交接' })).toBeDisabled();
    await expect(
      offlineAdapter.stopAndHandoverBot('b2', { successorType: 'none' }),
    ).rejects.toThrow(/控制面已断联/);
    unmountShell();

    // 3. TorchlingMount 同样渲染断联红条与冷启动 403 权限隔离提示
    const { unmount } = render(
      <TorchlingMount adapter={offlineAdapter} activeApp="mail" onNavigateApp={() => {}} />,
    );
    expect(await screen.findByText(/连接已中断 · 界面离线不代表 Bot 已停发/)).toBeInTheDocument();
    unmount();

    const forbiddenAdapter = new MockDataAdapter('normal_daily');
    vi.spyOn(forbiddenAdapter, 'getSessionMe').mockRejectedValueOnce(
      new TorchLinkHttpError('403_FORBIDDEN', '无权访问目标项目隔离区', 403),
    );
    render(
      <TorchlingMount adapter={forbiddenAdapter} activeApp="mail" onNavigateApp={() => {}} />,
    );
    expect(await screen.findByText('权限隔离提示（403）')).toBeInTheDocument();
    expect(screen.getByText('无权访问目标项目隔离区')).toBeInTheDocument();
  });

  it('[P0-5] 发信 11 项审批绑定快照摘要比对、单次消费 CAS 锁与确认未发后永久拒用旧 approval_id', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const check = await adapter.preSendCheck({
      senderMode: 'human',
      recipients: ['sales@starlight.example'],
      subject: '审批绑定校验',
      body: '仅询价正文',
      attachments: [],
    });
    const freeze = check.primaryFreeze!;
    expect(Object.keys(freeze.bindingSnapshot)).toHaveLength(11);

    // 1. 摘要不匹配 -> 拒绝发送
    const tampered = await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: 'sha256-bind:tampered',
      idempotency_key: 'idem_tamper_1',
    });
    expect(tampered.blocked).toBe(true);
    expect(tampered.message).toMatch(/快照摘要不一致/);

    // 2. 正常首次发送成功，再以新幂等键重复消费同一 approval_id -> CAS 锁拦截
    const ok = await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_ok_1',
    });
    expect(ok.blocked).toBe(false);

    const replay = await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_replay_2',
    });
    expect(replay.blocked).toBe(true);
    expect(replay.message).toMatch(/已被消费/);

    // 3. in_flight_unknown 经 manualReconcile 确认未发后，永久拒用旧 approval_id
    const unknownAdapter = new MockDataAdapter('high_risk_unknown_send');
    await unknownAdapter.manualReconcileMailAction('act_unknown_bc_01', {
      finding: 'confirmed_not_sent',
      checkedBy: '张伟',
      note: '已发箱未找到',
    });
    const reuseVoided = await unknownAdapter.sendMailAction('act_unknown_bc_01', {
      approval_id: 'apr_bc_unknown_01',
      expected_binding_digest: 'anything',
      idempotency_key: 'idem_reuse_voided',
    });
    expect(reuseVoided.blocked).toBe(true);
    expect(reuseVoided.message).toMatch(/永久作废/);
  });

  it('[P0-6] 私人日历严格 Schema 物理剥离敏感字段、禁止改期穿透且撤权后清除旧私人块', async () => {
    // 1. Zod strict Schema 拒绝任何含 title/summary/canSendEmail 的私人块
    expect(
      PrivateFreeBusyBlockSchema.safeParse({
        id: 'p1',
        layer: 'private',
        date: '2026-12-23',
        startTime: '14:00',
        endTime: '16:00',
        timezone: 'GMT+8',
        busyStatus: 'BUSY',
        source: 'freebusy_only',
        title: '看牙医',
      }).success,
    ).toBe(false);

    const adapter = new MockDataAdapter('normal_daily');

    // 2. 全分支显式拒绝针对私人块的改期/另提/取消/拒绝
    for (const mode of ['reschedule', 'counter', 'decline', 'cancel'] as const) {
      await expect(
        adapter.validateAndSendCalendarProposal({
          mode,
          eventId: 'ev2',
          title: '试图改期私人块',
          date: '2026-12-24',
          startTime: '14:00',
          endTime: '15:00',
          timezone: 'GMT+8',
        }),
      ).rejects.toThrow(/私人日历忙闲块/);
    }

    // 3. 撤权后 getCalendarWeek 清除 ev2，且外部预览 14:00–16:00 不再报 unavailable 而诚实输出 unknown
    await adapter.setPrivateCalendarAuth('revoked');
    const weekAfter = await adapter.getCalendarWeek();
    expect(weekAfter.events.some((e) => e.layer === 'private')).toBe(false);

    const preview = await adapter.getExternalAvailabilityPreview({ contactId: 'c1' });
    const wedAfternoon = preview.slots.find(
      (s) => s.date === '2026-12-23' && s.startTime === '14:00',
    );
    expect(wedAfternoon?.availability).toBe('unknown');
    expect(wedAfternoon?.displayText).toMatch(/可用性未知/);
  });

  it('[P0-7] HttpDataAdapter 强制 Zod 响应校验、超时与 401/403/网络错误结构化语义', async () => {
    // 1. SCHEMA_MISMATCH
    const badSchemaAdapter = new HttpDataAdapter({
      fetchImpl: vi.fn(
        async () => new Response(JSON.stringify({ invalid: true }), { status: 200 }),
      ),
    });
    await expect(badSchemaAdapter.getSessionMe()).rejects.toMatchObject({
      name: 'TorchLinkHttpError',
      code: 'SCHEMA_MISMATCH',
    });

    // 2. 403_FORBIDDEN & 401_UNAUTHENTICATED
    const forbiddenAdapter = new HttpDataAdapter({
      fetchImpl: vi.fn(
        async () => new Response(JSON.stringify({ message: '无权限' }), { status: 403 }),
      ),
    });
    await expect(forbiddenAdapter.listBots()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });

    const unauthAdapter = new HttpDataAdapter({
      fetchImpl: vi.fn(async () => new Response(JSON.stringify({}), { status: 401 })),
    });
    await expect(unauthAdapter.listBots()).rejects.toMatchObject({
      code: '401_UNAUTHENTICATED',
      status: 401,
    });

    // 3. TIMEOUT
    const slowAdapter = new HttpDataAdapter({
      timeoutMs: 25,
      fetchImpl: vi.fn(
        (_url, init) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () =>
              reject(new DOMException('Aborted', 'AbortError')),
            );
          }),
      ),
    });
    await expect(slowAdapter.getControlPlaneHealth()).rejects.toMatchObject({
      code: 'TIMEOUT',
    });

    // 4. 写接口发信仅传审批凭据 + 携带 Content-Type: application/json
    const mockSource = new MockDataAdapter('normal_daily');
    const sentSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      expect(url).toContain('/mail/actions/act_123/send');
      const headers = init?.headers as Record<string, string>;
      expect(headers['Content-Type']).toBe('application/json');
      const body = JSON.parse(String(init?.body));
      expect(body).toEqual({
        approval_id: 'apr_123',
        expected_binding_digest: 'sha256-bind:abc',
        idempotency_key: 'idem_123',
      });
      expect(body.simulateOutcomeUnknown).toBeUndefined();
      return new Response(
        JSON.stringify({
          actions: [],
          createdThreads: [],
          blocked: false,
          message: 'ok',
        }),
        { status: 200 },
      );
    });
    const writeAdapter = new HttpDataAdapter({ fetchImpl: sentSpy });
    await writeAdapter.sendMailAction('act_123', {
      approval_id: 'apr_123',
      expected_binding_digest: 'sha256-bind:abc',
      idempotency_key: 'idem_123',
    });
    expect(sentSpy).toHaveBeenCalledTimes(1);
    expect(mockSource).toBeTruthy();
  });

  it('[P0-8] 6 类撤销通道与 5 时间戳展示、停用 Bot 禁绑 AIC、L2a 不保码声明与离线包 2-of-3 元数据', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('multi_bot_handover_unconfirmed');

    // 1. 适配器层禁止给已停用/停用核对中 Bot 绑定 AIC
    await expect(
      adapter.bindNationalAic('b1', {
        aicCode: 'ARSP-2026-001',
        arspIssuer: 'ARSP-01',
        arspCredentialRef: 'CERT-123456',
      }),
    ).rejects.toThrow(/禁止绑定正式国家身份编码/);

    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    // 2. 合同初审 Bot 展开 6 类撤销通道 + 5 时间戳 + 2-of-3 + 下载入口
    await user.click(await screen.findByText('合同初审 Bot'));
    await user.click(await screen.findByRole('button', { name: /还有 2 项待核对/ }));

    expect(screen.getByText('客户端应用专用密码（SMTP/IMAP）')).toBeInTheDocument();
    expect(screen.getByText('OAuth 令牌与第三方授权（Consent）')).toBeInTheDocument();
    expect(screen.getByText('控制面与代发活跃会话')).toBeInTheDocument();
    expect(screen.getByText('自动转发与过滤规则检查')).toBeInTheDocument();
    expect(screen.getByText('CalDAV 日历同步令牌')).toBeInTheDocument();
    expect(screen.getByText('岗位邮箱人工收发可用性核验')).toBeInTheDocument();
    expect(screen.getAllByText(/授权终止：/).length).toBe(6);
    expect(screen.getAllByText(/服务商回执：/).length).toBe(6);
    expect(screen.getByText(/最近完整同步时间：/)).toBeInTheDocument();
    expect(screen.getByText(/2-of-3 离线门限密钥保护/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /下载密文交接包/ })).toBeInTheDocument();

    // 3. L2a 不单方承诺外部 AIC 保码声明
    expect(
      screen.getByText(/不单方承诺外部 AIC 保码，换模型保码以目标 ARSP 书面规则为准/),
    ).toBeInTheDocument();
  });

  it('[R-P1-2] 拒绝后再改期、取消改期提议后恢复原拒绝态，周月视图清晰辨认已取消', async () => {
    const adapter = new MockDataAdapter('normal_daily');

    // 1. 先拒绝 ev1
    await adapter.validateAndSendCalendarProposal({
      mode: 'decline',
      eventId: 'ev1',
      title: '恒星电气 · 技术交流',
      attendeeEmail: 'sales@starlight.example',
      date: '2026-12-23',
      startTime: '10:00',
      endTime: '10:45',
      timezone: 'GMT+8',
    });

    // 2. 再基于 ev1 发起改期提议
    const propRes = await adapter.validateAndSendCalendarProposal({
      mode: 'reschedule',
      eventId: 'ev1',
      title: '恒星电气 · 技术交流',
      attendeeEmail: 'sales@starlight.example',
      date: '2026-12-24',
      startTime: '15:00',
      endTime: '15:45',
      timezone: 'GMT+8',
    });
    const newProposal = propRes.events.find(
      (e) => e.layer !== 'private' && e.startTime === '15:00',
    )!;
    expect(newProposal).toBeDefined();

    // 3. 取消该改期提议 -> 原 ev1 必须恢复为 declined（清除“改期待确认”），新提议标为 cancelled
    const cancelRes = await adapter.validateAndSendCalendarProposal({
      mode: 'cancel',
      eventId: newProposal.id,
      title: '拟改期：恒星电气 · 技术交流',
      attendeeEmail: 'sales@starlight.example',
      date: '2026-12-24',
      startTime: '15:00',
      endTime: '15:45',
      timezone: 'GMT+8',
    });
    const restoredParent = cancelRes.events.find((e) => e.id === 'ev1');
    expect(restoredParent && restoredParent.layer !== 'private' && restoredParent.status).toBe(
      'declined',
    );
    expect(
      restoredParent && restoredParent.layer !== 'private' && restoredParent.statusLabel,
    ).toBe('已拒绝（未接受）');

    const cancelledProposal = cancelRes.events.find((e) => e.id === newProposal.id);
    expect(
      cancelledProposal && cancelledProposal.layer !== 'private' && cancelledProposal.status,
    ).toBe('cancelled');
  });

  it('[E-P1-3] 联系人解绑禁止删除最后一个已复核有效邮箱，主邮箱绝不回退至待复核地址', async () => {
    const adapter = new MockDataAdapter('deadline_conflict_contact_change');
    // c1 有 1 个已复核 primary (id_hn_primary) + 1 个未复核 pending_review (id_hn_pending)
    await expect(
      adapter.reviewContactIdentifier('c1', 'id_hn_primary', 'unlink'),
    ).rejects.toThrow(/不可解除最后一个已复核有效邮箱/);

    // 解绑未复核的 pending_review 则允许，且主邮箱不受影响
    const updated = await adapter.reviewContactIdentifier('c1', 'id_hn_pending', 'unlink');
    expect(updated.identifiers).toHaveLength(1);
    expect(updated.identifiers[0].email).toBe('sales@starlight.example');
  });

  it('[P0-3] 生产构建产物 dist/assets/*.js 零 Mock 演练与故障模拟残留校验', () => {
    const assetsDir = path.resolve(process.cwd(), 'apps/standalone-shell/dist/assets');
    if (!fs.existsSync(assetsDir)) return;
    const jsFiles = fs.readdirSync(assetsDir).filter((f) => f.endsWith('.js'));
    const forbidden = [
      '演练场景',
      '原型演练场景',
      '切换演练场景',
      'setScenario',
      'getAvailableScenarios',
      '模拟服务商回执超时',
      '模拟核验服务失联',
      'simulateUnreachable',
      'simulateOutcomeUnknown',
      'MockDataAdapter',
    ];
    for (const file of jsFiles) {
      const content = fs.readFileSync(path.join(assetsDir, file), 'utf8');
      for (const token of forbidden) {
        expect(content.includes(token), `Found forbidden token "${token}" in ${file}`).toBe(false);
      }
    }
  });
});
